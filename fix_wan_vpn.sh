#!/bin/sh
# ==============================================================================
# OpenWrt (Google WiFi Gale) - WAN / LAN VPN Routing Fix Script
# ==============================================================================
# این اسکریپت تنظیمات شبکه، فایروال و DHCP را برای عبور کامل ترافیک
# پورت WAN از فیلترشکن (Passwall2 / Xray) تنظیم و تصحیح می‌کند.
# ==============================================================================

set -e

echo "==> 1. پشتیبان‌گیری از تنظیمات فعلی..."
cp /etc/config/network /etc/config/network.bak.$(date +%s) 2>/dev/null || true
cp /etc/config/dhcp /etc/config/dhcp.bak.$(date +%s) 2>/dev/null || true

echo "==> 2. تنظیم اولویت و DNS روی اینترفیس‌های اینترنت (WAN و WWAN)..."
# پورت WAN: اولویت بالاتر (Metric 10)، جلوگیری از دریافت DNS مخرب ISP، استفاده از DNS امن
uci set network.wan.metric="10"
uci set network.wan.peerdns="0"
uci -q delete network.wan.dns
uci add_list network.wan.dns="1.1.1.1"
uci add_list network.wan.dns="8.8.8.8"

# اینترفیس وای‌فای WWAN (وای‌فای پشتیبان / Backup Wi-Fi): اولویت پشتیبان (Metric 20)
uci set network.wwan.metric="20"
uci set network.wwan.peerdns="0"
uci -q delete network.wwan.dns
uci add_list network.wwan.dns="1.1.1.1"
uci add_list network.wwan.dns="8.8.8.8"

echo "==> 3. غیرفعال‌سازی IPv6 روی اینترفیس WAN و شبکه LAN..."
# علت: در Passwall پروکسی IPv6 غیرفعال است (ipv6_tproxy=0). فعال بودن IPv6 روی WAN
# باعث می‌شد ترافیک دستگاه‌ها مستقیماً و بدون عبور از VPN به اینترنت مخابرات برود.
uci set network.wan6.disabled="1"
uci set dhcp.lan.dhcpv6="disabled"
uci set dhcp.lan.ra="disabled"
uci -q delete dhcp.lan.ra_flags

echo "==> 4. ذخیره تغییرات UCI..."
uci commit network
uci commit dhcp

echo "==> 5. اعمال تنظیمات شبکه و سرویس‌ها..."
ubus call network reload
/etc/init.d/odhcpd restart
/etc/init.d/dnsmasq restart

echo "==> 6. راه‌اندازی مجدد سرویس Passwall2..."
/etc/init.d/passwall2 restart

echo "==> تنظیمات با موفقیت اعمال شدند!"
