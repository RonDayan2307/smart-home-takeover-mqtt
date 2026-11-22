
#include <Arduino.h>
#include <cstring>

#include "device_profile.h"
#include "mqtt_service.h"
#include "secrets.h"

namespace {

constexpr uint32_t BEEP_MS = 500;
constexpr uint32_t MAX_ON_MS = 10000;

constexpr uint8_t BUZZER_PIN = 8;
constexpr uint8_t BUZZER_ON_LEVEL = HIGH;
constexpr uint8_t BUZZER_OFF_LEVEL = LOW;

const char* const SUBSCRIPTIONS[] = {"smarthome/buzzer/actions"};
const char* const PUBLICATIONS[] = {"smarthome/buzzer/info"};

enum class BuzzerMode {
    OFF,
    ON,
    BEEP
};

BuzzerMode mode = BuzzerMode::OFF;
uint32_t startedAt = 0;

void publishInfo(const char* message) {
    Serial.printf("[BUZZER] %s\n", message);

    if (!mqttPublish(PUBLICATIONS[0], message)) {
        Serial.println("[BUZZER] MQTT publish failed");
    }
}

void stopBuzzer(const char* event) {
    // Stop physical buzzer
    digitalWrite(BUZZER_PIN, BUZZER_OFF_LEVEL);

    mode = BuzzerMode::OFF;

    if (event != nullptr) {
        publishInfo(event);
    }
}

void startBuzzer(BuzzerMode requestedMode) {
    if (mode != BuzzerMode::OFF) {
        publishInfo("{\"event\":\"busy\",\"state\":\"ON\"}");
        return;
    }

    mode = requestedMode;
    startedAt = millis();

    // Activate physical buzzer
    digitalWrite(BUZZER_PIN, BUZZER_ON_LEVEL);

    if (mode == BuzzerMode::BEEP) {
        publishInfo("{\"event\":\"beep_started\",\"state\":\"ON\"}");
    } else {
        publishInfo("{\"event\":\"on\",\"state\":\"ON\"}");
    }
}

void buzzerSetup() {
    digitalWrite(BUZZER_PIN, BUZZER_OFF_LEVEL);
    pinMode(BUZZER_PIN, OUTPUT);

    mode = BuzzerMode::OFF;

    Serial.println("[BUZZER] Hardware initialized");
}

void buzzerOnMessage(const char* topic, const uint8_t* payload, unsigned int length) {
    if (strcmp(topic, SUBSCRIPTIONS[0]) != 0) {
        return;
    }

    if (length == 2 && memcmp(payload, "ON", 2) == 0) {
        startBuzzer(BuzzerMode::ON);
    }
    else if (length == 3 && memcmp(payload, "OFF", 3) == 0) {
        stopBuzzer("{\"event\":\"off\",\"state\":\"OFF\"}");
    }
    else if (length == 4 && memcmp(payload, "BEEP", 4) == 0) {
        startBuzzer(BuzzerMode::BEEP);
    } 
    else {
        publishInfo("{\"event\":\"invalid_command\"}");
    }
}

void buzzerLoop() {
    if (mode == BuzzerMode::OFF) {
        return;
    }

    // Stop the simulated buzzer if MQTT disconnects.
    if (!mqttIsConnected()) {
        mode = BuzzerMode::OFF;
        Serial.println("[BUZZER] Stopped: MQTT disconnected");
        return;
    }

    uint32_t duration = mode == BuzzerMode::BEEP ? BEEP_MS : MAX_ON_MS;

    if (millis() - startedAt >= duration) {
        if (mode == BuzzerMode::BEEP) {
            stopBuzzer("{\"event\":\"beep_completed\",\"state\":\"OFF\"}");
        } else {
            stopBuzzer("{\"event\":\"timeout\",\"state\":\"OFF\"}");
        }
    }
}

void buzzerConnected() {
    mode = BuzzerMode::OFF;
    publishInfo( "{\"event\":\"connected\",\"state\":\"OFF\"}");
}

void buzzerDisconnected() {
    digitalWrite(BUZZER_PIN, BUZZER_OFF_LEVEL);

    mode = BuzzerMode::OFF;

    Serial.println("[BUZZER] MQTT disconnected - buzzer stopped");
}

} // namespace

const DeviceProfile DEVICE = {
    "esp32c6-buzzer",

    MQTT_BUZZER_USERNAME,
    MQTT_BUZZER_PASSWORD,

    SUBSCRIPTIONS,
    sizeof(SUBSCRIPTIONS) / sizeof(SUBSCRIPTIONS[0]),

    PUBLICATIONS,
    sizeof(PUBLICATIONS) / sizeof(PUBLICATIONS[0]),

    buzzerOnMessage, // Handle MQTT message arrives
    buzzerSetup, // On Startup
    buzzerLoop, // On Every main loop iteration
    buzzerConnected, // On MQTT reconnects
    buzzerDisconnected // On MQTT disconnect
};
