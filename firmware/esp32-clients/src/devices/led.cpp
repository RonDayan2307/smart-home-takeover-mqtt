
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
constexpr uint8_t LED_PIN = 20;

constexpr uint8_t LED_ON_LEVEL = HIGH;
constexpr uint8_t LED_OFF_LEVEL = LOW;

// ==========================================
// LED state
// ==========================================

enum class LedMode {
    OFF,
    ON,
};

const char* modeToString(LedMode mode) {
    switch (mode) {
        case LedMode::ON:  return "ON";
        case LedMode::OFF: return "OFF";
    }
    return "UNKNOWN";
}

LedMode currentMode = LedMode::OFF;

uint32_t lastToggleAt = 0;

// ==========================================
// MQTT configuration
// ==========================================

const char* const SUBSCRIPTIONS[] = {"smarthome/led/actions"};
const char* const PUBLICATIONS[] = {"smarthome/led/info"};

// ==========================================
// MQTT publishing
// ==========================================

void publishInfo(const char* message) {
    Serial.printf("[LED] %s\n", message);

    if (!mqttPublish(PUBLICATIONS[0], message)) {
        Serial.println("[LED] MQTT publish failed");
    }
}

// Builds a JSON string describing the current LED state, ready to publish.
String getInfo() {
    char msg[128];
    snprintf(msg, sizeof(msg),
             "{\"event\":\"get_info\",\"state\":\"%s\",\"last_toggle_ms\":%lu}",
             modeToString(currentMode),
             static_cast<unsigned long>(lastToggleAt));
    return String(msg);
}

// ==========================================
// LED control
// ==========================================

void setLed(bool on) {
    currentMode = on ? LedMode::ON : LedMode::OFF;
    digitalWrite(LED_PIN, on ? LED_ON_LEVEL : LED_OFF_LEVEL);
}

void changeMode(LedMode newMode) {
    if (currentMode == newMode) {
        char msg[96];
        const char* modeStr = modeToString(currentMode);
        snprintf(msg, sizeof(msg), "{\"event\":\"already_%s\",\"state\":\"%s\"}", modeStr, modeStr);
        publishInfo(msg);
        return;
    }

    lastToggleAt = millis();

    if (newMode == LedMode::OFF) {
        setLed(false);
        publishInfo("{\"event\":\"off\",\"state\":\"OFF\"}");
    } else {
        setLed(true);
        publishInfo("{\"event\":\"on\",\"state\":\"ON\"}");
    }
}

// ==========================================
// Device lifecycle: Setup
// ==========================================

void ledSetup() {
    Serial.println("[LED] Initializing device");

    digitalWrite(LED_PIN, LED_OFF_LEVEL);
    pinMode(LED_PIN, OUTPUT);

    setLed(false);
    Serial.println("[LED] Hardware initialized");
}

// ==========================================
// Device lifecycle: MQTT messages
// ==========================================

void ledOnMessage(const char* topic, const uint8_t* payload, unsigned int length) {
    if (strcmp(topic, SUBSCRIPTIONS[0]) != 0) {
        return;
    }

    Serial.printf("[LED] MQTT message received on %s\n", topic);

    // ON
    if (length == 2 && memcmp(payload, "ON", 2) == 0) {
        changeMode(LedMode::ON);
        return;
    }

    // OFF
    if (length == 3 && memcmp(payload, "OFF", 3) == 0) {
        changeMode(LedMode::OFF);
        return;
    }

    // GET_INFO
    if (length == 8 && memcmp(payload, "GET_INFO", 8) == 0) {
        publishInfo(getInfo().c_str());
        return;
    }

    // Unknown command
    publishInfo("{\"event\":\"invalid_command\"}");
}

// ==========================================
// Device lifecycle: Main loop
// ==========================================

void ledLoop() {
    // Stop LED activity if MQTT is disconnected.
    if (!mqttIsConnected()) {

        if (currentMode != LedMode::OFF) {
            setLed(false);
            Serial.println("[LED] MQTT disconnected - LED OFF");
        }
        return;
    }
}

// ==========================================
// Device lifecycle: MQTT connected
// ==========================================

void ledConnected() {
    Serial.println("[LED] MQTT connected");

    setLed(false);
    publishInfo("{\"event\":\"connected\",\"state\":\"OFF\"}");
}

// ==========================================
// Device lifecycle: MQTT disconnected
// ==========================================

void ledDisconnected() {
    Serial.println("[LED] MQTT disconnected");
    setLed(false);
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
