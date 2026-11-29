#include <Arduino.h>
#include <cstring>

#include "device_profile.h"
#include "mqtt_service.h"
#include "secrets.h"

namespace {

// ==========================================
// Buzzer hardware configuration
// ==========================================

constexpr uint8_t BUZZER_PIN = 8;
constexpr uint8_t BUZZER_ON_LEVEL = HIGH;
constexpr uint8_t BUZZER_OFF_LEVEL = LOW;

// While armed: a short beep every ARMED_BEEP_INTERVAL_MS.
constexpr uint32_t ARMED_BEEP_MS = 100;
constexpr uint32_t ARMED_BEEP_INTERVAL_MS = 2000;

// While triggered the buzzer is on continuously.
// Safety cap: the siren stops by itself after this long and the alarm
// returns to ARMED.
constexpr uint32_t SIREN_TIMEOUT_MS = 60000;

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

void setBuzzer(bool on) {
    digitalWrite(BUZZER_PIN, on ? BUZZER_ON_LEVEL : BUZZER_OFF_LEVEL);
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
    setBuzzer(false);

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

    // Continuous beep: stays on until disarmed or timed out.
    setBuzzer(true);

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

    digitalWrite(BUZZER_PIN, BUZZER_OFF_LEVEL);
    pinMode(BUZZER_PIN, OUTPUT);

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
                setBuzzer(false);

                cooldownActive = true;
                cooldownStartedAt = now;

                publishEvent("siren_timeout");
            }
            break;

        case AlarmState::ARMED:
            // Non-blocking interval beep: short beep at the start of each interval.
            setBuzzer((now - armedAt) % ARMED_BEEP_INTERVAL_MS < ARMED_BEEP_MS);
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
