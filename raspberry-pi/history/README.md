# Historical configuration

The initial Mosquitto configuration used plaintext `listener 1883`. It was superseded by TLS-only port 8883 before deployment. If available, `capture-current-state.sh` copies the original `mosquitto.conf.pre-tls` here **only for documentation**.

**Do not use the historical configuration to deploy or restart the broker.**
