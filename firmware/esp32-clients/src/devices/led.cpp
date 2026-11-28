
#include <Arduino.h>
#include <cstring>

#include "device_profile.h"
#include "mqtt_service.h"
#include "secrets.h"

namespace {

// ==========================================
// LED hardware configuration
// ==========================================

// Onboard blue LED - ESP32-C6 SuperMini
constexpr uint8_t LED_PIN = 15;

constexpr uint8_t LED_ON_LEVEL = HIGH;
constexpr uint8_t LED_OFF_LEVEL = LOW;

constexpr uint32_t BLINK_INTERVAL_MS = 500;

// ==========================================
// LED state
// ==========================================

enum class LedMode {
    OFF,
    ON,
    BLINK
};

LedMode currentMode = LedMode::OFF;

bool ledIsOn = false;
uint32_t lastToggleAt = 0;

// ==========================================
// MQTT configuration
// ==========================================

const char* const SUBSCRIPTIONS[] = {
    "smarthome/led/actions"
};

const char* const PUBLICATIONS[] = {
    "smarthome/led/info"
};

// ==========================================
// MQTT publishing
// ==========================================

void publishInfo(const char* message) {
    Serial.printf("[LED] %s\n", message);

    if (!mqttPublish(PUBLICATIONS[0], message)) {
        Serial.println("[LED] MQTT publish failed");
    }
}

// ==========================================
// LED control
// ==========================================

void setLed(bool on) {
    ledIsOn = on;

    digitalWrite(
        LED_PIN,
        on ? LED_ON_LEVEL : LED_OFF_LEVEL
    );
}

void turnOffLocal() {
    currentMode = LedMode::OFF;
    setLed(false);
}

void changeMode(LedMode newMode) {
    currentMode = newMode;
    lastToggleAt = millis();

    switch (currentMode) {

        case LedMode::OFF:
            setLed(false);

            publishInfo(
                "{\"event\":\"off\","
                "\"state\":\"OFF\"}"
            );
            break;

        case LedMode::ON:
            setLed(true);

            publishInfo(
                "{\"event\":\"on\","
                "\"state\":\"ON\"}"
            );
            break;

        case LedMode::BLINK:
            setLed(true);

            publishInfo(
                "{\"event\":\"blink_started\","
                "\"state\":\"BLINK\"}"
            );
            break;
    }
}

// ==========================================
// Device lifecycle: Setup
// ==========================================

void ledSetup() {
    Serial.println("[LED] Initializing device");

    digitalWrite(LED_PIN, LED_OFF_LEVEL);
    pinMode(LED_PIN, OUTPUT);

    turnOffLocal();

    Serial.println("[LED] Hardware initialized");
}

// ==========================================
// Device lifecycle: MQTT messages
// ==========================================

void ledOnMessage(
    const char* topic,
    const uint8_t* payload,
    unsigned int length
) {
    if (strcmp(topic, SUBSCRIPTIONS[0]) != 0) {
        return;
    }

    Serial.printf(
        "[LED] MQTT message received on %s\n",
        topic
    );

    // ON
    if (length == 2 &&
        memcmp(payload, "ON", 2) == 0) {

        changeMode(LedMode::ON);
        return;
    }

    // OFF
    if (length == 3 &&
        memcmp(payload, "OFF", 3) == 0) {

        changeMode(LedMode::OFF);
        return;
    }

    // BLINK
    if (length == 5 &&
        memcmp(payload, "BLINK", 5) == 0) {

        changeMode(LedMode::BLINK);
        return;
    }

    // PING
    if (length == 4 &&
        memcmp(payload, "PING", 4) == 0) {

        publishInfo("{\"event\":\"pong\"}");
        return;
    }

    // Unknown command
    publishInfo(
        "{\"event\":\"invalid_command\"}"
    );
}

// ==========================================
// Device lifecycle: Main loop
// ==========================================

void ledLoop() {

    // Stop LED activity if MQTT is disconnected.
    if (!mqttIsConnected()) {

        if (currentMode != LedMode::OFF) {
            turnOffLocal();

            Serial.println(
                "[LED] MQTT disconnected - LED OFF"
            );
        }

        return;
    }

    // Nothing to do unless blinking.
    if (currentMode != LedMode::BLINK) {
        return;
    }

    uint32_t now = millis();

    if (now - lastToggleAt >= BLINK_INTERVAL_MS) {

        lastToggleAt = now;

        // Toggle without blocking MQTT processing.
        setLed(!ledIsOn);
    }
}

// ==========================================
// Device lifecycle: MQTT connected
// ==========================================

void ledConnected() {
    Serial.println("[LED] MQTT connected");

    turnOffLocal();

    publishInfo(
        "{\"event\":\"connected\","
        "\"state\":\"OFF\"}"
    );
}

// ==========================================
// Device lifecycle: MQTT disconnected
// ==========================================

void ledDisconnected() {
    Serial.println("[LED] MQTT disconnected");

    turnOffLocal();
}

// ==========================================
// Device profile
// ==========================================

} // namespace

const DeviceProfile DEVICE = {
    "esp32c6-led",

    MQTT_LED_USERNAME,
    MQTT_LED_PASSWORD,

    SUBSCRIPTIONS,
    sizeof(SUBSCRIPTIONS) / sizeof(SUBSCRIPTIONS[0]),

    PUBLICATIONS,
    sizeof(PUBLICATIONS) / sizeof(PUBLICATIONS[0]),

    ledOnMessage,
    ledSetup,
    ledLoop,
    ledConnected,
    ledDisconnected
};
