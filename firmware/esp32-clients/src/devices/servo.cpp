#include <Arduino.h>

#include "device_profile.h"
#include "secrets.h"

namespace {

// TODO: define topics, e.g. "home/door/cmd"
constexpr const char* SUBSCRIBE_TOPICS[] = {};
constexpr const char* PUBLISH_TOPICS[] = {};

void onMessage(const char* topic, const uint8_t* payload, unsigned int length) {
    // TODO: handle incoming MQTT messages
}

void onSetup() {
    // TODO: initialize servo hardware
}

void onLoop() {
    // TODO: timeouts / fail-safe behavior
}

} // namespace

// The servo drives the door, so it uses the DOOR MQTT credentials.
const DeviceProfile DEVICE = {
    .clientIdPrefix = "servo",
    .mqttUsername = MQTT_DOOR_USERNAME,
    .mqttPassword = MQTT_DOOR_PASSWORD,
    .subscribeTopics = SUBSCRIBE_TOPICS,
    .subscribeCount = 0,
    .publishTopics = PUBLISH_TOPICS,
    .publishCount = 0,
    .onMessage = onMessage,
    .onSetup = onSetup,
    .onLoop = onLoop,
    .onConnected = nullptr,
    .onDisconnected = nullptr,
};
