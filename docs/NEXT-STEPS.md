# Next actions, in order

1. **Capture and review** the actual Mac and Pi public/configuration files in this repository.
2. **Publish a private GitHub repository** after the preflight check and a manual diff/staged-file review.
3. **Test TLS and MQTT messaging** using a client with the correct CA public certificate and `mqttuser` credentials; verify server name/IP and MQTT publish/subscribe.
4. **Test negative cases:** connection without credentials must be rejected; untrusted CA or hostname mismatch must fail TLS verification; make sure plaintext port 1883 is not published.
5. **Verify network controls:** router no external forwarding to port 8883, ideally reserve Pi's IP via DHCP and apply network segmentation/firewall as appropriate.
6. **Define wiring and client roles:** sensor list, actuators, publishers, subscribers, topic taxonomy, command safety, per-device identities.
7. **ACLs:** roles/clients are defined in `scripts/dynsec-bootstrap.sh` (Dynamic Security). Still to do: run it on the broker, then test denied subscriptions/publications (stolen device credential, guest, viewer, wrong password).
8. **Operational hardening:** backups (separate private secret store), renewal reminder before 2027-11-15, updates, monitor reachability, optional health/auto-recovery, reboot tests.
