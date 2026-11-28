
#include <Arduino.h>
#include <cstring>
#include <cstdio>

#include "device_profile.h"
#include "mqtt_service.h"
#include "secrets.h"

namespace {

// ==========================================
// Servo hardware configuration
// ==========================================

constexpr uint8_t SERVO_PIN = 4;
constexpr uint32_t SERVO_FREQ = 50;
constexpr uint8_t SERVO_RESOLUTION = 14;

// Conservative PWM limits until calibration
constexpr uint16_t SERVO_MIN_US = 1300;
constexpr uint16_t SERVO_MAX_US = 1700;
constexpr uint16_t SERVO_CENTER_US = 1500;

// Logical positions, NOT physical degrees
constexpr uint16_t MIN_POSITION = 0;
constexpr uint16_t MAX_POSITION = 280;
constexpr uint16_t CENTER_POSITION = 140;

constexpr uint16_t CLOSED_UNLOCKED_ANGLE = 5;
constexpr uint16_t OPEN_UNLOCKED_ANGLE = 95;
constexpr uint16_t CLOSED_LOCKED_ANGLE = 185;
constexpr uint16_t OPEN_LOCKED_ANGLE = 275;

constexpr uint32_t PWM_PERIOD_US =
    1000000UL / SERVO_FREQ;

constexpr uint32_t PWM_MAX_DUTY =
    (1UL << SERVO_RESOLUTION) - 1;

// ==========================================
// Door state
// ==========================================

enum class DoorState {
    UNKNOWN,
    CLOSED_UNLOCKED,
    OPEN_UNLOCKED,
    CLOSED_LOCKED,
    OPEN_LOCKED
};

bool servoReady = false;

uint16_t targetPosition = CENTER_POSITION;
uint16_t targetPulseUs = SERVO_CENTER_US;

DoorState commandedState = DoorState::UNKNOWN;

// ==========================================
// MQTT configuration
// ==========================================

const char* const SUBSCRIPTIONS[] = {
    "smarthome/door/actions"
};

const char* const PUBLICATIONS[] = {
    "smarthome/door/info",
    "smarthome/door/state"
};

// ==========================================
// State helpers
// ==========================================

const char* stateName(DoorState state) {
    switch (state) {
        case DoorState::CLOSED_UNLOCKED:
            return "CLOSED_UNLOCKED";

        case DoorState::OPEN_UNLOCKED:
            return "OPEN_UNLOCKED";

        case DoorState::CLOSED_LOCKED:
            return "CLOSED_LOCKED";

        case DoorState::OPEN_LOCKED:
            return "OPEN_LOCKED";

        default:
            return "UNKNOWN";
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
// MQTT publishing
// ==========================================

void publishInfo(const char* message) {
    Serial.printf("[DOOR] %s\n", message);

    if (!mqttPublish(PUBLICATIONS[0], message)) {
        Serial.println("[DOOR] MQTT publish failed");
    }
}

void publishState(const char* event) {
    char message[256];

    snprintf(
        message,
        sizeof(message),
        "{\"event\":\"%s\","
        "\"state\":\"%s\","
        "\"door\":\"%s\","
        "\"lock\":\"%s\","
        "\"servo_ready\":%s,"
        "\"verified\":false,"
        "\"target_position\":%u,"
        "\"pulse_us\":%u}",
        event,
        stateName(commandedState),
        doorPositionName(commandedState),
        lockStateName(commandedState),
        servoReady ? "true" : "false",
        targetPosition,
        targetPulseUs
    );

    publishInfo(message);

    if (!mqttPublish(PUBLICATIONS[1], message)) {
        Serial.println("[DOOR] State publish failed");
    }
}

// ==========================================
// Servo PWM control
// ==========================================

// Maps logical position 0..280 to 1300..1700 us.
// This is NOT a physical 280-degree rotation.
uint16_t positionToPulse(uint16_t position) {
    return SERVO_MIN_US +
        (uint32_t)(position - MIN_POSITION) *
        (SERVO_MAX_US - SERVO_MIN_US) /
        (MAX_POSITION - MIN_POSITION);
}

bool writeServoPulse(uint16_t pulseUs) {
    if (!servoReady ||
        pulseUs < SERVO_MIN_US ||
        pulseUs > SERVO_MAX_US) {
        return false;
    }

    uint32_t duty =
        (uint32_t)pulseUs * PWM_MAX_DUTY /
        PWM_PERIOD_US;

    return ledcWrite(SERVO_PIN, duty);
}

void commandPosition(
    uint16_t position,
    DoorState newState,
    const char* event
) {
    if (!servoReady) {
        publishInfo(
            "{\"event\":\"error\","
            "\"reason\":\"servo_not_ready\"}"
        );
        return;
    }

    if (position < MIN_POSITION ||
        position > MAX_POSITION) {
        publishInfo(
            "{\"event\":\"error\","
            "\"reason\":\"position_out_of_range\"}"
        );
        return;
    }

    uint16_t pulseUs = positionToPulse(position);

    if (!writeServoPulse(pulseUs)) {
        publishInfo(
            "{\"event\":\"error\","
            "\"reason\":\"pwm_write_failed\"}"
        );
        return;
    }

    targetPosition = position;
    targetPulseUs = pulseUs;
    commandedState = newState;

    Serial.printf(
        "[SERVO] Commanded position=%u, pulse=%u us\n",
        position,
        pulseUs
    );

    publishState(event);
}

// ==========================================
// MQTT command helpers
// ==========================================

bool payloadEquals(
    const uint8_t* payload,
    unsigned int length,
    const char* expected
) {
    size_t expectedLength = strlen(expected);

    return length == expectedLength &&
        memcmp(payload, expected, expectedLength) == 0;
}

// Parse SET:<logical_position>
// Accepts integers 0 through 999;
// commandPosition checks the allowed range.
bool parsePosition(
    const uint8_t* payload,
    unsigned int length,
    uint16_t& position
) {
    if (length < 5 ||
        length > 7 ||
        memcmp(payload, "SET:", 4) != 0) {
        return false;
    }

    uint16_t value = 0;

    for (unsigned int i = 4; i < length; i++) {
        if (payload[i] < '0' ||
            payload[i] > '9') {
            return false;
        }

        value = value * 10 + (payload[i] - '0');
    }

    position = value;
    return true;
}

// ==========================================
// Device lifecycle: Setup
// ==========================================

void servoSetup() {
    Serial.println("[DOOR] Initializing");
    Serial.println("[SERVO] EMAX ES08MA II");

    servoReady = ledcAttach(
        SERVO_PIN,
        SERVO_FREQ,
        SERVO_RESOLUTION
    );

    if (!servoReady) {
        Serial.println("[SERVO] PWM initialization failed");
        return;
    }

    // Center PWM output on startup.
    // The physical servo may move when powered.
    if (!writeServoPulse(SERVO_CENTER_US)) {
        Serial.println("[SERVO] Centering failed");
        servoReady = false;
        return;
    }

    targetPosition = CENTER_POSITION;
    targetPulseUs = SERVO_CENTER_US;
    commandedState = DoorState::UNKNOWN;

    Serial.println("[SERVO] PWM initialized");
    Serial.println("[SERVO] Center commanded");
}

// ==========================================
// Device lifecycle: MQTT messages
// ==========================================

void servoOnMessage(
    const char* topic,
    const uint8_t* payload,
    unsigned int length
) {
    if (strcmp(topic, SUBSCRIPTIONS[0]) != 0) {
        return;
    }

    if (payloadEquals(payload, length, "PING")) {
        publishInfo("{\"event\":\"pong\"}");
        return;
    }

    if (payloadEquals(payload, length, "STATUS")) {
        publishState("status");
        return;
    }

    if (payloadEquals(
        payload, length, "CLOSED_UNLOCKED"
    )) {
        commandPosition(
            CLOSED_UNLOCKED_ANGLE,
            DoorState::CLOSED_UNLOCKED,
            "state_commanded"
        );
        return;
    }

    if (payloadEquals(
        payload, length, "OPEN_UNLOCKED"
    )) {
        commandPosition(
            OPEN_UNLOCKED_ANGLE,
            DoorState::OPEN_UNLOCKED,
            "state_commanded"
        );
        return;
    }

    if (payloadEquals(
        payload, length, "CLOSED_LOCKED"
    )) {
        commandPosition(
            CLOSED_LOCKED_ANGLE,
            DoorState::CLOSED_LOCKED,
            "state_commanded"
        );
        return;
    }

    if (payloadEquals(
        payload, length, "OPEN_LOCKED"
    )) {
        commandPosition(
            OPEN_LOCKED_ANGLE,
            DoorState::OPEN_LOCKED,
            "state_commanded"
        );
        return;
    }

    // Manual position command
    uint16_t requestedPosition = 0;

    if (parsePosition(
        payload,
        length,
        requestedPosition
    )) {
        // An arbitrary position does not establish
        // a known door or lock state.
        commandPosition(
            requestedPosition,
            DoorState::UNKNOWN,
            "position_commanded"
        );
        return;
    }

    publishInfo(
        "{\"event\":\"invalid_command\"}"
    );
}

// ==========================================
// Device lifecycle: Main loop
// ==========================================

void servoLoop() {
    // LEDC generates PWM independently.
    // Future additions:
    // - Physical position feedback
    // - Movement timeout monitoring
    // - State verification
}

// ==========================================
// Device lifecycle: MQTT connected
// ==========================================

void servoConnected() {
    Serial.println("[DOOR] MQTT connected");

    publishState("connected");
}

// ==========================================
// Device lifecycle: MQTT disconnected
// ==========================================

void servoDisconnected() {
    Serial.println("[DOOR] MQTT disconnected");

    // Keep the existing PWM command.
    // Do not automatically open or close.
    //
    // The commanded state is not proof
    // of actual door or lock position.
}

} // namespace

// ==========================================
// Device profile
// ==========================================

const DeviceProfile DEVICE = {
    "esp32c6-door",

    MQTT_DOOR_USERNAME,
    MQTT_DOOR_PASSWORD,

    SUBSCRIPTIONS,
    sizeof(SUBSCRIPTIONS) / sizeof(SUBSCRIPTIONS[0]),

    PUBLICATIONS,
    sizeof(PUBLICATIONS) / sizeof(PUBLICATIONS[0]),

    servoOnMessage,
    servoSetup,
    servoLoop,
    servoConnected,
    servoDisconnected
};
