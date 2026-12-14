# پروتکل‌ها

| پروتکل | انتقال | UDP لازم دارد | توضیح |
|---|---|---|---|
| VLESS + Reality | TCP 443 | نه | کانفیگ اصلی |
| VLESS + XHTTP + Reality | TCP | نه | پشتیبان فیلترینگ سنگین |
| VLESS + WS + TLS (CDN) | TCP | نه | پشت کلادفلر، آی‌پی اصلی پنهان |
| Trojan | TCP | نه | جایگزین TLS |
| Shadowsocks 2022 | TCP/UDP | اختیاری | ساده و سریع |
| Hysteria2 | UDP | بله | روی NAT بدون UDP کار نمی‌کند |
| WireGuard | UDP | بله | روی NAT بدون UDP کار نمی‌کند |
| TUIC v5 | UDP | بله | خروجی کلاینت |
| MTProto | TCP | نه | فقط پروکسی تلگرام |
| SOCKS5 / HTTP | TCP | نه | پروکسی برای هر اپ |

قانون: روی سرور NAT بدون فوروارد UDP، پروتکل‌های UDP کار نمی‌کنند؛ از TCP استفاده کن.
