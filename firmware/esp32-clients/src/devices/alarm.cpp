#include <Arduino.h>
#include <cstring>

#include "device_profile.h"
#include "mqtt_service.h"
#include "secrets.h"

namespace {

// ==========================================
// Buzzer hardware configuration
// ==========================================

constexpr uint8_t BUZZER_PIN = 6;
constexpr uint32_t BUZZER_PWM_RESOLUTION_BITS = 8;
constexpr uint32_t BUZZER_PWM_INITIAL_FREQ_HZ = 2000;

// Tone frequencies (a passive buzzer is required for ledcWriteTone).
constexpr uint32_t ARMED_BEEP_FREQ_HZ = 2000;
constexpr uint32_t SIREN_LOW_FREQ_HZ = 1000;
constexpr uint32_t SIREN_HIGH_FREQ_HZ = 2500;
constexpr uint32_t SIREN_TONE_MS = 400; // Duration of each siren tone before it alternates.

// While armed: a short beep every ARMED_BEEP_INTERVAL_MS.
constexpr uint32_t ARMED_BEEP_MS = 50;
constexpr uint32_t ARMED_BEEP_INTERVAL_MS = 2000;

// While triggered the siren alternates between two tones continuously.
// Safety cap: the siren stops by itself after this long and the alarm
// returns to ARMED.
constexpr uint32_t SIREN_TIMEOUT_MS = 20000;

// After a siren timeout, door alerts are ignored for this long. Otherwise the
// door (still open and locked) would retrigger the siren within 500 ms.
constexpr uint32_t RETRIGGER_COOLDOWN_MS = 30000;

// ==========================================
// Alarm state
// ==========================================

enum class AlarmState {
    DISARMED,   // Silent, door alerts are ignored.
    ARMED,      // Beeps at intervals, waiting for a door alert.
    TRIGGERED   // Continuous beep until disarmed or timed out.
};

AlarmState currentState = AlarmState::DISARMED;

uint32_t triggeredAt = 0;
uint32_t armedAt = 0; // Start of the interval-beep pattern.

bool cooldownActive = false;
uint32_t cooldownStartedAt = 0;

const char* stateName(AlarmState state) {
    switch (state) {
        case AlarmState::DISARMED:  return "DISARMED";
        case AlarmState::ARMED:     return "ARMED";
        case AlarmState::TRIGGERED: return "TRIGGERED";
        default:                    return "UNKNOWN";
    }
}

// ==========================================
// MQTT configuration
// ==========================================

const char* const SUBSCRIPTIONS[] = {"smarthome/alarm/actions", "smarthome/door/alert"};
const char* const PUBLICATIONS[] = {"smarthome/alarm/info"};

// ==========================================
// MQTT publishing
// ==========================================

void publishInfo(const char* message) {
    Serial.printf("[ALARM] %s\n", message);

    if (!mqttPublish(PUBLICATIONS[0], message)) {
        Serial.println("[ALARM] MQTT publish failed");
    }
}

// Builds a JSON string describing the alarm state.
String getInfo(const char* event) {
    char msg[128];

    snprintf(msg, sizeof(msg), "{\"event\":\"%s\",\"state\":\"%s\"}", event, stateName(currentState));
    return String(msg);
}

void publishEvent(const char* event) {
    publishInfo(getInfo(event).c_str());
}

// ==========================================
// Buzzer control
// ==========================================

// Plays a tone at freqHz; 0 silences the buzzer.
// Skips the call when the frequency is unchanged, since this runs every loop.
void setBuzzerTone(uint32_t freqHz) {
    static uint32_t currentFreq = 0;
    if (freqHz == currentFreq) {
        return;
    }
    currentFreq = freqHz;
    ledcWriteTone(BUZZER_PIN, freqHz);
}

// ==========================================
// State transitions
// ==========================================

void arm() {
    if (currentState != AlarmState::DISARMED) {
        publishEvent("state_unchanged");
        return;
    }

    currentState = AlarmState::ARMED;
    cooldownActive = false;

    // The interval beeps start immediately (first beep confirms arming).
    armedAt = millis();

    publishEvent("armed");
}

void disarm() {
    if (currentState == AlarmState::DISARMED) {
        publishEvent("state_unchanged");
        return;
    }

    currentState = AlarmState::DISARMED;
    cooldownActive = false;
    setBuzzerTone(0);

    publishEvent("disarmed");
}

void trigger() {
    // Alerts are ignored unless armed. While already triggered the siren keeps
    // going and its timeout is not extended.
    if (currentState != AlarmState::ARMED) {
        return;
    }

    if (cooldownActive && millis() - cooldownStartedAt < RETRIGGER_COOLDOWN_MS) {
        return;
    }

    currentState = AlarmState::TRIGGERED;
    cooldownActive = false;
    triggeredAt = millis();

    // Siren tone starts immediately; alarmLoop() alternates it.
    setBuzzerTone(SIREN_HIGH_FREQ_HZ);

    publishEvent("triggered");
}

// ==========================================
// MQTT command helpers
// ==========================================

bool payloadEquals(const uint8_t* payload, unsigned int length, const char* expected) {
    size_t expectedLength = strlen(expected);
    return length == expectedLength && memcmp(payload, expected, expectedLength) == 0;
}

// ==========================================
// Device lifecycle: Setup
// ==========================================

void alarmSetup() {
    Serial.println("[ALARM] Initializing device");

    // Arduino-ESP32 core 3.x API (required for ESP32-C6): attach the pin to a
    // LEDC channel, then drive it with ledcWriteTone().
    if (!ledcAttach(BUZZER_PIN, BUZZER_PWM_INITIAL_FREQ_HZ, BUZZER_PWM_RESOLUTION_BITS)) {
        Serial.println("[ALARM] LEDC attach failed");
    }
    setBuzzerTone(0);

    currentState = AlarmState::DISARMED;

    Serial.println("[ALARM] Hardware initialized");
}

// ==========================================
// Device lifecycle: MQTT messages
// ==========================================

void alarmOnMessage(const char* topic, const uint8_t* payload, unsigned int length) {
    if (strcmp(topic, SUBSCRIPTIONS[0]) == 0) {
        Serial.printf("[ALARM] MQTT message received on %s\n", topic);

        if (payloadEquals(payload, length, "ARM")) {
            arm();
        }
        else if (payloadEquals(payload, length, "DISARM")) {
            disarm();
        }
        else {
            publishInfo("{\"event\":\"invalid_command\"}");
        }
    }
    else if (strcmp(topic, SUBSCRIPTIONS[1]) == 0) {
        // Any message on the door alert topic is an alert; the payload is not parsed.
        trigger();
    }
}

// ==========================================
// Device lifecycle: Main loop
// ==========================================

void alarmLoop() {
    uint32_t now = millis();

    switch (currentState) {
        case AlarmState::TRIGGERED:
            if (now - triggeredAt >= SIREN_TIMEOUT_MS) {
                // Back to ARMED: silence the siren and resume the interval beeps.
                currentState = AlarmState::ARMED;
                armedAt = now;
                setBuzzerTone(0);

                cooldownActive = true;
                cooldownStartedAt = now;

                publishEvent("siren_timeout");
            }
            else {
                // Two-tone siren: alternate high/low every SIREN_TONE_MS.
                bool high = ((now - triggeredAt) / SIREN_TONE_MS) % 2 == 0;
                setBuzzerTone(high ? SIREN_HIGH_FREQ_HZ : SIREN_LOW_FREQ_HZ);
            }
            break;

        case AlarmState::ARMED:
            // Non-blocking interval beep: short beep at the start of each interval.
            setBuzzerTone((now - armedAt) % ARMED_BEEP_INTERVAL_MS < ARMED_BEEP_MS ? ARMED_BEEP_FREQ_HZ : 0);
            break;

        case AlarmState::DISARMED:
            break;
    }
}

// ==========================================
// Device lifecycle: MQTT connected
// ==========================================

void alarmConnected() {
    Serial.println("[ALARM] MQTT connected");

    publishEvent("connected");
}

// ==========================================
// Device lifecycle: MQTT disconnected
// ==========================================

void alarmDisconnected() {
    Serial.println("[ALARM] MQTT disconnected");

    // Fail-safe: keep the current state. An armed alarm stays armed and a
    // sounding siren keeps sounding until its timeout, since it cannot be
    // disarmed while offline.
}

} // namespace

const DeviceProfile DEVICE = {
    "esp32c6-alarm",

    MQTT_ALARM_USERNAME,
    MQTT_ALARM_PASSWORD,

    SUBSCRIPTIONS,
    sizeof(SUBSCRIPTIONS) / sizeof(SUBSCRIPTIONS[0]),

    PUBLICATIONS,
    sizeof(PUBLICATIONS) / sizeof(PUBLICATIONS[0]),

    alarmOnMessage,   // Handle MQTT message arrives
    alarmSetup,       // On Startup
    alarmLoop,        // On Every main loop iteration
    alarmConnected,   // On MQTT reconnects
    alarmDisconnected // On MQTT disconnect
};
