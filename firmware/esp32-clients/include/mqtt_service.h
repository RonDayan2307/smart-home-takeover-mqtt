#pragma once

void mqttSetup();
void mqttLoop();

bool mqttIsConnected();

bool mqttPublish(const char* topic, const char* payload);
