#include <Arduino.h>

#include "device_profile.h"
#include "mqtt_service.h"

void setup() {
    Serial.begin(115200);
    delay(2000);

    // Initialize hardware first
    if (DEVICE.onSetup != nullptr) {
        DEVICE.onSetup();
    }

    // Initialize Wi-Fi, TLS and MQTT
    mqttSetup();
}

void loop() {
    // Check device timeouts and fail-safe behavior
    if (DEVICE.onLoop != nullptr) {
        DEVICE.onLoop();
    }

    // Process MQTT communication
    mqttLoop();
}
