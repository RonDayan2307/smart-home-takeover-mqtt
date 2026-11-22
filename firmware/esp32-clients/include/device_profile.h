#pragma once

#include <Arduino.h>
#include <stddef.h>
#include <stdint.h>

using MessageHandler = void (*)(const char* topic, const uint8_t* payload, unsigned int length); // onMessage callback implemention 
using LifecycleHook = void (*)();

struct DeviceProfile {
    const char* clientIdPrefix; // Prefix of the clientID. (ClientID = <clientIdPrefix>-<device_mac_address>)

    const char* mqttUsername; // Username to authorize with in the mqtt broker
    const char* mqttPassword; // Password to authorize with in the mqtt broker

    const char* const* subscribeTopics; // List of topics the device should subscribe to.
    size_t subscribeCount;


    const char* const* publishTopics; // List of topics the device should publish to.
    size_t publishCount;

    MessageHandler onMessage; // On MQTT message arrives

    // Device-specific lifecycle hooks
    LifecycleHook onSetup; // On Startup
    LifecycleHook onLoop; // On Every main loop iteration
    LifecycleHook onConnected; // On MQTT reconnects
    LifecycleHook onDisconnected; // On MQTT reconnect
};

// Exactly one device implementation defines this.
extern const DeviceProfile DEVICE;
