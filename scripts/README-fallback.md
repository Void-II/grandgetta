# Python helpers — optional fallback

The default path is the Rust binary (`grandgetta bootstrap|checker|gen|agent|
apply|backup|probe|smart|intake-full|privacy|multilayer|ip-shield|guard|
fingerprint`). These Python scripts remain as an optional fallback for
machines without the Rust binary. They are not used by the installer,
the checker cron, or `gakctl.sh` when the Rust binary is present.
