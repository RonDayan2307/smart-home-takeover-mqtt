#include <Arduino.h>
#include <cstring>
#include <cstdio>
#include <esp32-hal-rmt.h>

#include "device_profile.h"
#include "mqtt_service.h"
#include "secrets.h"

namespace {

// ==========================================
// LED hardware configuration
// ==========================================

constexpr uint8_t LED_PIN = 20;
constexpr uint8_t LED_COUNT = 4;

constexpr uint32_t RMT_FREQ = 10000000;
constexpr size_t RMT_SYMBOL_COUNT = LED_COUNT * 24 + 1;
constexpr uint32_t RMT_TIMEOUT_MS = 100;

struct Color {
    uint8_t r;
    uint8_t g;
    uint8_t b;
};

constexpr Color RED   = {64, 0, 0};
constexpr Color GREEN = {0, 64, 0};

rmt_data_t ledData[RMT_SYMBOL_COUNT] = {};

bool ledReady = false;

uint32_t lastAlert = 0;
constexpr uint32_t ALERT_INTERVAL_MS = 500;

// ==========================================
// Door state
// ==========================================

enum class DoorState {
    CLOSED_UNLOCKED,
    OPEN_UNLOCKED,
    CLOSED_LOCKED,
    OPEN_LOCKED
};

DoorState currentState = DoorState::CLOSED_LOCKED;

const char* stateName(DoorState state) {
    switch (state) {
        case DoorState::CLOSED_UNLOCKED: return "CLOSED_UNLOCKED";
        case DoorState::OPEN_UNLOCKED:   return "OPEN_UNLOCKED";
        case DoorState::CLOSED_LOCKED:   return "CLOSED_LOCKED";
        case DoorState::OPEN_LOCKED:     return "OPEN_LOCKED";
        default:                        return "UNKNOWN";
    }
}

const char* doorPositionName(DoorState state) {
    switch (state) {
        case DoorState::CLOSED_UNLOCKED:
        case DoorState::CLOSED_LOCKED:
            return "CLOSED";

        case DoorState::OPEN_UNLOCKED:
        case DoorState::OPEN_LOCKED:
            return "OPEN";

        default:
            return "UNKNOWN";
    }
}

const char* lockStateName(DoorState state) {
    switch (state) {
        case DoorState::CLOSED_LOCKED:
        case DoorState::OPEN_LOCKED:
            return "LOCKED";

        case DoorState::CLOSED_UNLOCKED:
        case DoorState::OPEN_UNLOCKED:
            return "UNLOCKED";

        default:
            return "UNKNOWN";
    }
}

// ==========================================
// MQTT configuration
// ==========================================

const char* const SUBSCRIPTIONS[] = {"smarthome/door/position", "smarthome/door/lock"};
const char* const PUBLICATIONS[] = {"smarthome/door/info", "smarthome/door/alert"};

// ==========================================
// MQTT publishing
// ==========================================

void publishInfo(const char* message) {
    Serial.printf("[DOOR] %s\n", message);

    if (!mqttPublish(PUBLICATIONS[0], message)) {
        Serial.println("[DOOR] MQTT info publish failed");
    }
}

// Builds a JSON string describing the commanded door state.
String getInfo(const char* event) {
    char msg[256];

    snprintf(msg, sizeof(msg),
             "{\"event\":\"%s\",\"state\":\"%s\","
             "\"door\":\"%s\",\"lock\":\"%s\","
             "\"led_ready\":%s}",
             event,
             stateName(currentState),
             doorPositionName(currentState),
             lockStateName(currentState),
             ledReady ? "true" : "false");

    return String(msg);
}

void publishAlert() {
    String message = getInfo("alert");

    Serial.printf("[DOOR][ALERT] %s\n", message.c_str());

    if (!mqttPublish(PUBLICATIONS[1], message.c_str())) {
        Serial.println("[DOOR] MQTT alert publish failed");
    }
}

// ==========================================
// LED control
// ==========================================

// Encode one WS2812-compatible LED in GRB order.
// At 10 MHz, each RMT tick is 100 ns.
void setPixel(uint8_t index, Color color) {
    const uint8_t channels[] = {color.g, color.r, color.b};

    size_t offset = index * 24;

    for (uint8_t channel : channels) {
        for (int bit = 7; bit >= 0; --bit) {
            bool value = (channel >> bit) & 1;

            ledData[offset].level0 = 1;
            ledData[offset].duration0 = value ? 8 : 4;

            ledData[offset].level1 = 0;
            ledData[offset].duration1 = value ? 4 : 8;

            ++offset;
        }
    }
}

bool setLed(Color doorColor, Color lockColor) {
    if (!ledReady) {
        return false;
    }

    // LEDs 0-1: door position. LEDs 2-3: lock state.
    for (uint8_t i = 0; i < LED_COUNT; ++i) {
        setPixel(i, i < LED_COUNT / 2 ? doorColor : lockColor);
    }

    // Reset/latch: keep the data line LOW for 300 us.
    rmt_data_t& reset = ledData[RMT_SYMBOL_COUNT - 1];

    reset.level0 = 0;
    reset.duration0 = 1500;
    reset.level1 = 0;
    reset.duration1 = 1500;

    return rmtWrite(LED_PIN, ledData, RMT_SYMBOL_COUNT, RMT_TIMEOUT_MS);
}

bool setDoor(DoorState state) {
    bool success = false;

    switch (state) {
        case DoorState::CLOSED_UNLOCKED:
            success = setLed(RED, GREEN);
            break;

        case DoorState::OPEN_UNLOCKED:
            success = setLed(GREEN, GREEN);
            break;

        case DoorState::CLOSED_LOCKED:
            success = setLed(RED, RED);
            break;

        case DoorState::OPEN_LOCKED:
            success = setLed(GREEN, RED);
            break;
    }

    if (success) {
        // Start the alert timer only when entering OPEN_LOCKED.
        if (state == DoorState::OPEN_LOCKED && currentState != DoorState::OPEN_LOCKED) {
            lastAlert = millis();
        }

        currentState = state;
    }

    return success;
}

void changeState(DoorState newState) {
    if (!ledReady) {
        publishInfo("{\"event\":\"error\",\"reason\":\"led_not_ready\"}");
        return;
    }

    if (currentState == newState) {
        publishInfo(getInfo("state_unchanged").c_str());
        return;
    }

    if (!setDoor(newState)) {
        publishInfo("{\"event\":\"error\",\"reason\":\"led_write_failed\"}");
        return;
    }

    publishInfo(getInfo("state_commanded").c_str());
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

void doorSetup() {
    Serial.println("[DOOR] Initializing device");

    digitalWrite(LED_PIN, LOW);
    pinMode(LED_PIN, OUTPUT);

    ledReady = rmtInit(LED_PIN, RMT_TX_MODE, RMT_MEM_NUM_BLOCKS_1, RMT_FREQ);

    if (!ledReady) {
        Serial.println("[DOOR] RMT initialization failed");
        return;
    }

    if (!setDoor(currentState)) {
        ledReady = false;
        Serial.println("[DOOR] LED initialization failed");
        return;
    }

    Serial.println("[DOOR] Hardware initialized");
}

// ==========================================
// Device lifecycle: MQTT messages
// ==========================================

void doorOnMessage(const char* topic, const uint8_t* payload, unsigned int length) {
    bool isPositionTopic = strcmp(topic, SUBSCRIPTIONS[0]) == 0;
    bool isLockTopic = strcmp(topic, SUBSCRIPTIONS[1]) == 0;

    if (!isPositionTopic && !isLockTopic) {
        return;
    }

    Serial.printf("[DOOR] MQTT message received on %s\n", topic);

    bool isOpen =
        currentState == DoorState::OPEN_UNLOCKED ||
        currentState == DoorState::OPEN_LOCKED;

    bool isLocked =
        currentState == DoorState::CLOSED_LOCKED ||
        currentState == DoorState::OPEN_LOCKED;

    if (isPositionTopic) {

        if (payloadEquals(payload, length, "OPEN")) {
            changeState(isLocked
                ? DoorState::OPEN_LOCKED
                : DoorState::OPEN_UNLOCKED);
            return;
        }
        else if (payloadEquals(payload, length, "CLOSED")) {
            changeState(isLocked
                ? DoorState::CLOSED_LOCKED
                : DoorState::CLOSED_UNLOCKED);
            return;
        }

    }
    else if (isLockTopic) {

        if (payloadEquals(payload, length, "LOCK")) {
            // A bolt cannot extend into an open door. Rejecting this keeps
            // OPEN_LOCKED reachable only by opening a locked door (an intrusion),
            // so a LOCK command can never set off the alarm.
            if (isOpen) {
                publishInfo(getInfo("lock_rejected_door_open").c_str());
                return;
            }

            changeState(DoorState::CLOSED_LOCKED);
            return;
        }
        else if (payloadEquals(payload, length, "UNLOCK")) {
            changeState(isOpen
                ? DoorState::OPEN_UNLOCKED
                : DoorState::CLOSED_UNLOCKED);
            return;
        }
    }

    publishInfo("{\"event\":\"invalid_command\"}");
}

// ==========================================
// Device lifecycle: Main loop
// ==========================================

void doorLoop() {
    if (currentState == DoorState::OPEN_LOCKED && mqttIsConnected()) {
        uint32_t now = millis();

        if (now - lastAlert >= ALERT_INTERVAL_MS) {
            lastAlert = now;
            publishAlert();
        }
    }

    // The LEDs retain their last commanded color.
}

// ==========================================
// Device lifecycle: MQTT connected
// ==========================================

void doorConnected() {
    Serial.println("[DOOR] MQTT connected");

    publishInfo(getInfo("connected").c_str());
}

// ==========================================
// Device lifecycle: MQTT disconnected
// ==========================================

void doorDisconnected() {
    Serial.println("[DOOR] MQTT disconnected");

    // Preserve the last commanded door and lock state.
}

// ==========================================
// Device profile
// ==========================================

} // namespace

const DeviceProfile DEVICE = {
    "esp32c6-door",

    MQTT_DOOR_USERNAME,
    MQTT_DOOR_PASSWORD,

    SUBSCRIPTIONS,
    sizeof(SUBSCRIPTIONS) / sizeof(SUBSCRIPTIONS[0]),

    PUBLICATIONS,
    sizeof(PUBLICATIONS) / sizeof(PUBLICATIONS[0]),

    doorOnMessage,
    doorSetup,
    doorLoop,
    doorConnected,
    doorDisconnected
};
