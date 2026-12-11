<div dir="rtl">

# OpenWrt Inspector — سامانه متن‌باز پایش، کنترل دسترسی و مدیریت روتر OpenWrt

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Open Source](https://img.shields.io/badge/Open%20Source-100%25-brightgreen.svg)](#)
[![Platform](https://img.shields.io/badge/Platform-OpenWrt%20(Python%203%20%2B%20nftables)-orange.svg)](#)

**انتخاب زبان / Language:** [نسخه فارسی](#fa) | [English Version](#en)

---

<a id="fa"></a>

## 🌐 OpenWrt چیست و چرا فیلترشکن متمرکز (VLESS + Passwall2 + Xray)؟

### ۱. OpenWrt چیست و چه کارهایی انجام می‌دهد؟
**OpenWrt** یک سیستم‌عامل متن‌باز بر پایه لینوکس است که جایگزین فریمور محدود و بسته کارخانه‌ای روترها (مثل Google WiFi، TP-Link، Xiaomi، MikroTik و...) می‌شود. با نصب OpenWrt، روتر شما عملاً به یک سرور شبکه لینوکسی تمام‌عیار تبدیل می‌شود که در سطح هسته (`Linux Kernel`) به شما کنترل کامل می‌دهد:

- **مسیریابی پیشرفته (Routing & Failover):** مدیریت هم‌زمان چند ورودی اینترنت (کابل شبکه WAN، وای‌فای Repeater/WWAN، مودم USB/LTE) با اولویت‌بندی (`Metric`) و جابه‌جایی خودکار هنگام قطعی.
- **فایروال و دستکاری بسته در هسته (`nftables` / `fw4`):** فیلترینگ ترافیک در لایه ۲ (`netdev`) و لایه ۳/۴ (`inet`)، هدایت شفاف پورت‌ها (`TPROXY` / `REDIRECT`) و کنترل دقیق پهنای‌باند بدون نیاز به نرم‌افزار جانبی روی گوشی یا کامپیوتر.
- **مدیریت متمرکز DNS و DHCP (`dnsmasq` / `odhcpd`):** کنترل کامل روی نحوه دریافت آی‌پی دستگاه‌ها، جلوگیری از نشت DNS و اعمال سیاست‌های مسدودسازی در سطح کل شبکه.
- **اجرای سرویس‌های اختصاصی (`procd`):** امکان اجرای اسکریپت‌ها و سرویس‌های سبک پایتون یا C به‌صورت دائمی در پس‌زمینه (`Daemon`) همراه با پایش سخت‌افزاری، `cBPF` و اتصال مستقیم به `netfilter`.

### ۲. مفهوم فیلترشکن متمرکز روی روتر (Centralized Proxy Gateway)
در روش سنتی، باید روی تک‌تک گوشی‌ها، لپ‌تاپ‌ها، تبلت‌ها، تلویزیون‌های هوشمند و کنسول‌ها کلاینت VPN نصب و کانفیگ کنید که چند مشکل اساسی دارد:
1. دستگاه‌هایی مثل **Smart TV، کنسول‌های بازی (PS5/Xbox)، اپل‌تی‌وی و گجت‌های IoT** اصلاً قابلیت نصب کلاینت‌های مدرن مثل `v2rayNG` یا `Shadowrocket` را ندارند.
2. مصرف باتری گوشی بالا می‌رود و مدیریت یا تغییر کانفیگ روی ده‌ها دستگاه وقت‌گیر است.
3. مهمان‌ها یا اعضای خانواده مدام با قطعی یا اشتراک‌گذاری کانفیگ درگیر هستند.

در معماری **فیلترشکن متمرکز با OpenWrt + Passwall2 + Xray-core**:
- روتر خودتان یک **تونل رمزنگاری‌شده واحد** (با پروتکل‌هایی مثل **VLESS + Reality**، **VLESS + WebSocket + TLS**، **Trojan** و...) از طریق هسته **Xray** در سرویس **Passwall2** برقرار می‌کند.
- **Passwall2** با کمک `nftables` (`TPROXY`) ترافیک خروجی شبکه داخلی (`br-lan`) را به‌صورت شفاف (**Transparent Proxy**) از روی پورت‌های شبکه جمع‌آوری کرده و بدون نیاز به هیچ برنامه‌ای روی دستگاه‌های کاربر، از تونل VLESS عبور می‌دهد.
- سرویس `dnsmasq` اختصاصی Passwall2 (معمولاً روی پورت `2004`) درخواست‌های DNS را به‌صورت امن و بدون مسموم‌سازی (Anti-Poisoning) حل‌وفصل می‌کند.
- در نتیجه، هر دستگاهی که به وای‌فای یا پورت LAN روتر وصل شود، **از لحظه اول و به‌صورت خودکار اینترنت آزاد و بدون فیلتر دارد**.

### ۳. چالش‌های واقعی شبکه متمرکز و هدف این پروژه
هنگام پیاده‌سازی فیلترشکن متمرکز و مدیریت شبکه خانگی روی OpenWrt، چند چالش جدی به وجود می‌آید که ابزارهای پیش‌فرض LuCI به‌سادگی پوشش نمی‌دهند:
1. **نشت و دور زدن VPN روی WAN (مخصوصاً با IPv6 و Metric):**
   - فعال بودن پیش‌فرض `wan6` و انتشار IPv6 توسط `odhcpd` در حالی که `ipv6_tproxy` در Passwall2 خاموش است باعث می‌شود گوشی‌ها و سیستم‌عامل‌های مدرن ترافیک را از مسیر IPv6 و بدون VPN مستقیم به اینترنت اپراتور بفرستند.
   - تداخل `Metric` بین `wan` (کابل) و `wwan` (وای‌فای پشتیبان) وقتی هر دو در رِنج مشابه مودم اصلی باشند (`192.168.1.0/24`) جدول مسیریابی لینوکس و اسکریپت Hotplug سرویس Passwall2 را مختل می‌کند.
   - فعال بودن `peerdns=1` روی WAN باعث دریافت DNS اپراتور، پاسخ‌های جعلی فیلترینگ (مثل `10.10.34.34`) و مسدود شدن توسط مکانیزم امنیتی `rebind_protection` می‌شود.
   - اتصال اشتباه کابل اینترنت به پورت `<...>` (LAN) به‌جای پورت کُره زمین (`WAN`) در روترهایی مثل Google WiFi باعث Bridge شدن ترافیک در لایه ۲ و دور خوردن کامل فایروال و VPN می‌شود.
2. **نیاز به شفافیت، امنیت و مدیریت دسترسی در شبکه داخلی:**
   - وقتی روتر اینترنت آزاد را بین همه پخش می‌کند، مدیر شبکه نیاز دارد بداند **چه دستگاهی** دقیقاً (مدل گوشی/لپ‌تاپ، نه فقط یک MAC تصادفی یا نام عمومی) به شبکه وصل شده، **چه سایت‌هایی** با **چه حجم مصرفی (دانلود/آپلود)** باز شده‌اند، بتواند **سایت‌ها یا دسته‌های مشخصی را با الگوهای Wildcard مسدود کند** و برای دستگاه‌های خاص **محدودیت سرعت** یا **قطع کامل اینترنت** اعمال کند — بدون اینکه سرویس‌های Passwall2/Xray را خراب کند!

پروژه **OpenWrt Inspector** یک مجموعه ابزار **کاملاً متن‌باز (Open Source تحت مجوز MIT)** و سبک (بدون وابستگی‌های سنگین خارجی و تنها با تکیه بر Python 3 استاندارد، هسته لینوکس `cBPF`، `nf_conntrack` و `nftables`) است که دقیقاً برای حل این نیازها طراحی و پیاده‌سازی شده است.

---

## ✨ قابلیت‌ها و کارهای پیاده‌سازی‌شده در این پروژه

این مخزن شامل **سه بخش اصلی و مکمل یکدیگر** است:

### ۱. پنل وب پایشگر ترافیک، فیلترکننده Wildcard و کنترل سرعت (`lan-traffic-web`)
یک سرویس کامل تحت `procd` با رابط کاربری وب **فارسی راست‌چین (RTL)**، تم روشن/تاریک و بدون نیاز به کتابخانه خارجی Python (`stdlib-only`):

- **شنود کم‌مصرف در سطح هسته (`TrafficSniffer` با `cBPF`):**
  - نصب فیلتر بایت‌کد اختصاصی `cBPF` روی سوکت خام (`AF_PACKET`) اینترفیس `br-lan`؛ ترافیک حجیم رمزنگاری‌شده در همان هسته لینوکس دور ریخته می‌شود و فقط بسته‌های متادیتا به فضای کاربر می‌آیند:
    - درخواست‌های **DNS** (پورت `53` در IPv4 و IPv6)
    - هندشیک **HTTPS TLS `ClientHello` SNI** (پورت `443` TCP، با پشتیبانی کامل از بسته‌های چندتکه‌ای و هندشیک‌های بزرگ پساکوانتومی `X25519MLKEM768`)
    - بسته‌های **QUIC Initial SNI** (پورت `443` UDP مطابق RFC 9001 نسخه‌های v1 و v2 با رمزگشایی در حافظه از طریق اتصال مستقیم `ctypes` به `libcrypto.so.3` / OpenSSL برای `AES-128-ECB/GCM` و `HKDF`)
    - هدر `Host` در درخواست‌های **HTTP** (پورت `80` TCP)
- **محاسبه حجم دانلود و آپلود به تفکیک دستگاه و سایت (`FlowByteTracker`):**
  - فعال‌سازی خودکار `net.netfilter.nf_conntrack_acct=1` و خواندن دوره‌ای `/proc/net/nf_conntrack` هر ۴ ثانیه (بدون کپی بسته‌ها در Userspace).
  - نگاشت دقیق دلتای بایت‌های ارسالی (`tx_bytes`) و دریافتی (`rx_bytes`) به دامنه‌های استخراج‌شده از SNI/HTTP/DNS و Reverse PTR.
- **مسدودکننده هوشمند دامنه با پشتیبانی Wildcard (`BlockManager` + `DNSFilterProxy`):**
  - تعریف قوانین سراسری (`all`) یا اختصاصی برای یک MAC خاص با الگوهایی مثل `*.porn.*`، `*casino*` یا `tiktok.com`.
  - اجرای **پروکسی DNS داخلی (UDP و TCP روی IPv4 و IPv6 پورت `5355`)** با ریدایرکت `nftables` (`dstnat -5`): دامنه‌های مسدودشده پاسخ `NXDOMAIN` می‌گیرند و سایر درخواست‌ها مستقیم به DNS سرویس Passwall2 (پیش‌فرض `127.0.0.1:2004`) یا `dnsmasq` (`53`) هدایت می‌شوند.
  - **مقابله با دور زدن فیلتر (Anti-Bypass):** مسدودسازی خودکار پورت DoT (`853`) و آی‌پی‌ها/دامنه‌های معروف DoH و iCloud Private Relay (`1.1.1.1`، `8.8.8.8`، `9.9.9.9`، `mask.icloud.com` و...) برای دستگاه‌های دارای قانون فعال.
  - **قطع فوری جریان‌های باز (Active Flow Killer):** رزولوشن آی‌پی دامنه‌های مسدودشده (با مستثنی‌سازی رِنج‌های CDN مشترک مثل Cloudflare، Fastly و Google برای جلوگیری از اختلال سایر سایت‌ها)، افزودن به ست‌های `nftables` (`inet lan_blocker`) و تزریق فریم خام `TCP RST/ACK` برای قطع آنی نشست‌های HTTP/HTTPS.
- **قطع کامل اینترنت و محدودکننده سرعت هر دستگاه (`DevicePolicyManager`):**
  - اعمال محدودیت در لایه ۲ (`table netdev lan_shaper` روی `ingress` و `egress` اینترفیس `br-lan`) بر اساس **آدرس MAC**.
  - مزیت کلیدی اعمال در لایه ۲: حتی اگر دستگاه از **Passwall2/Xray `TPROXY`**، **IPv6** یا **IP جدید DHCP** استفاده کند، محدودیت سرعت یا قطع اینترنت دقیقاً پابرجا می‌ماند، در حالی که ارتباطات ضروری شبکه مثل ARP، NDP، DHCP و دسترسی به پنل/SSH روتر (`22` و `8080`) همیشه باز می‌ماند.
  - امکان قطع کامل اینترنت یا تعیین سقف دانلود و آپلود (از `64 Kbps` تا `1,000,000 Kbps`) همراه با دکمه‌های پیش‌تنظیم سریع در رابط کاربری.
- **ذخیره‌سازی امن برای حافظه فلش روتر (`TrafficStore`):**
  - استفاده از **SQLite با حالت WAL** و نوشتن دسته‌ای (Batched Flush هر ۱۲ ثانیه) جهت جلوگیری از استهلاک فلش روتر، به همراه پاک‌سازی خودکار داده‌های قدیمی‌تر از ۱۴ روز.
- **امنیت، احراز هویت و گزارش‌گیری:**
  - هش رمز عبور با **PBKDF2-SHA256** (۱۲۰٬۰۰۰ تکرار + Salt تصادفی)، نشست کوکی `HttpOnly; SameSite=Lax` و محدودیت ضد بروت‌فورس (مسدودسازی موقت IP پس از ۵ ورود ناموفق در ۱۲۰ ثانیه).
  - داشبورد آمار کلی و پربازدیدترین سایت‌ها (بر اساس حجم مصرف یا تعداد بازدید)، حالت نمایش تجمیعی و تایم‌لاین لحظه‌ای، جستجو، فیلتر دامنه‌های نویز سیستمی و **خروجی CSV**.
  - همگام‌سازی خودکار نام و مدل دستگاه‌ها از فایل وضعیت ربات تلگرام (`/opt/tg-router-bot/state.json`) در کنار `/tmp/dhcp.leases`، `ip neigh` و `hostapd`.

### ۲. ربات تلگرام مانیتورینگ و شناسایی چندلایه دستگاه‌ها (`tg-router-bot`)
یک سرویس مستقل دیگر (`tg-router-bot/bot.py`) با تکیه بر Python 3 استاندارد که علاوه بر ارسال اعلان لحظه‌ای اتصال/قطع دستگاه‌ها به تلگرام، نام دقیق و مشخصات فنی دستگاه‌ها را در `state.json` ذخیره می‌کند تا پنل وب هم از آن استفاده کند:

- **پایش زنده کلاینت‌های Wi-Fi و LAN:** خواندن وضعیت کلاینت‌ها از `ubus call hostapd.* get_clients` (یا `iw dev` به عنوان جایگزین) برای وای‌فای (باند فرکانسی، نسل Wi-Fi 4/5/6 و قدرت سیگنال dBm) و بررسی `carrier` + `ip neigh` برای کابل LAN، همراه با زمان ارفاق (`6` ثانیه برای وای‌فای و `30` ثانیه برای کابل) جهت جلوگیری از اعلان‌های کاذب هنگام خواب گوشی.
- **شناسایی ۵ لایه‌ای مدل دستگاه (حتی با MAC تصادفی گوشی‌های جدید):**
  1. **DHCP و میزبان‌های ایستا:** `/tmp/dhcp.leases` و `uci show dhcp`.
  2. **دیتابیس سازندگان IEEE OUI:** خواندن `/usr/share/arp-scan/ieee-oui.txt` یا `oui.tsv` و تشخیص خودکار مک‌آدرس‌های تصادفی (`Private Wi-Fi Address`).
  3. **شنود غیرفعال با فیلتر `cBPF` روی `br-lan` (`PassiveSniffer`):** استخراج DHCP Options (`Option 12` Hostname، `Option 55` PRL برای تشخیص دقیق سیستم‌عامل، `Option 60` Vendor Class)، رکوردهای `mDNS / Bonjour` (`rpMd`, `model`, `md`, `fn`)، تبلیغات `SSDP / UPnP` و دریافت فایل XML توضیحات دستگاه در LAN، پروفایلینگ دامنه‌های DNS سیستمی برندها (Apple، Xiaomi، Samsung، Huawei، LG TV، PlayStation، Xbox، Tuya و...) و استخراج مدل از `User-Agent` در ترافیک HTTP.
  4. **کاوش فعال غیرتهاجمی (`ActiveProber`):** بررسی سریع پورت‌های مشخصه شبکه محلی (`62078` آیفون، `8008/8009` Google Cast `eureka_info`، `5555` Android ADB، `445/135` ویندوز، `631/9100` پرینتر، `554` دوربین RTSP)، استعلام NetBIOS (`UDP 137`)، کوئری‌های mDNS و `SSDP M-SEARCH`.
  5. **جدول داخلی کد مدل‌های Apple و Android + نام‌گذاری دستی (`/rename`):** تبدیل کدهایی مثل `iPhone17,1` یا `SM-S928` یا کدهای Xiaomi/Redmi/POCO به نام بازاری واقعی دستگاه.
- **دستورات ربات تلگرام:**
  - `/start` و `/stop`: فعال یا غیرفعال‌سازی اعلان‌ها برای چت مجاز (`allowed_chat_ids`)
  - `/devices`: لیست دستگاه‌های متصل فعلی با آی‌پی، MAC، قدرت سیگنال و مدت اتصال
  - `/history`: تاریخچه ۱۵ دستگاه آخر دیده‌شده
  - `/info <شماره یا MAC>`: نمایش جزئیات کامل تمام لایه‌های اثرانگشت دستگاه (OUI، DHCP Opt55، پورت‌های باز، mDNS/SSDP/DNS/UA)
  - `/rename <شماره یا MAC> <نام جدید>`: ثبت نام دلخواه (مثلاً `آیفون علی`)؛ این نام بلافاصله در داشبورد وب هم نمایش داده می‌شود (برای حذف نام از `-` استفاده کنید)
  - `/status` و `/help`: نمایش آپ‌تایم روتر و سرویس، مصرف RAM و راهنما

### ۳. اسکریپت اصلاح مسیریابی VPN و جلوگیری از نشت WAN (`fix_wan_vpn.sh`)
یک اسکریپت `sh` برای حل مشکلات رایج عبور ترافیک WAN از Passwall2:
- تهیه بکاپ زمان‌دار از `/etc/config/network` و `/etc/config/dhcp`.
- تنظیم `metric="10"` روی `wan` و `metric="20"` روی `wwan` برای جلوگیری از تداخل مسیریابی و حفظ Failover خودکار.
- غیرفعال‌سازی `peerdns` روی WAN/WWAN و ست کردن DNSهای امن `1.1.1.1` و `8.8.8.8` جهت جلوگیری از مسموم‌سازی DNS و خطای `DNS-rebind attack`.
- غیرفعال‌سازی کامل `wan6` و انتشار IPv6 در شبکه داخلی (`dhcp.lan.dhcpv6="disabled"` و `dhcp.lan.ra="disabled"`) برای بستن نشت ترافیک بدون VPN روی IPv6.
- ری‌استارت مرتب `network`، `odhcpd`، `dnsmasq` و `passwall2`.

---

## 📁 ساختار مخزن

```text
openwrt-inspector/
├── README.md                        # مستندات دوزبانه (فارسی + انگلیسی)
├── LICENSE                          # مجوز متن‌باز MIT
├── .gitignore                       # جلوگیری از پوش شدن توکن‌ها، config.json و دیتابیس‌ها
├── .gitattributes                   # تضمین پایان خط LF برای اسکریپت‌های OpenWrt
├── fix_wan_vpn.sh                   # اسکریپت اصلاح نشت IPv6، DNS و اولویت WAN/WWAN برای Passwall2
├── install-lan-traffic-web.sh       # نصب‌کننده تک‌فایلی و مستقل پنل وب (همراه با آرشیو داخلی)
├── lan-traffic-web/                 # کد منبع سرویس وب، پایشگر، مسدودکننده و محدودکننده سرعت
│   ├── app.py                       # هسته سرویس پایتون (cBPF + QUIC/TLS + DNS Proxy + nftables + API)
│   ├── config.example.json          # نمونه فایل تنظیمات پنل وب
│   ├── lan-traffic-web.init         # اسکریپت سرویس procd برای OpenWrt
│   └── static/
│       ├── index.html               # رابط کاربری وب (فارسی RTL، تک‌صفحه‌ای)
│       ├── styles.css               # استایل مدرن واکنش‌گرا با پشتیبانی Dark/Light Mode
│       └── app.js                   # منطق فرانت‌اند داشبورد، نمودارها، فیلتر و مدیریت قوانین
└── tg-router-bot/                   # کد منبع ربات تلگرام و شناسایی چندلایه دستگاه‌ها
    ├── bot.py                       # سرویس ربات تلگرام + cBPF Sniffer + ActiveProber
    ├── config.example.json          # نمونه فایل تنظیمات ربات تلگرام
    └── tg-router-bot.init           # اسکریپت سرویس procd برای OpenWrt
```

---

## 🚀 راهنمای کامل نصب و راه‌اندازی روی OpenWrt

### پیش‌نیازها روی روتر OpenWrt
این پروژه **کاملاً بدون وابستگی pip** نوشته شده و فقط به پکیج‌های استاندارد Python 3 و `nftables` در OpenWrt نیاز دارد:

- **OpenWrt نسخه 24.10 / 25.x (پکیج‌منیجر `apk`):**
```sh
apk update
apk add python3 python3-sqlite3 python3-ctypes python3-logging python3-urllib python3-email nftables-json
# اختیاری ولی بسیار توصیه‌شده برای شناسایی سازنده دستگاه‌ها در tg-router-bot:
apk add arp-scan
```

- **OpenWrt نسخه 22.03 / 23.05 (پکیج‌منیجر `opkg`):**
```sh
opkg update
opkg install python3 python3-sqlite3 python3-ctypes python3-logging python3-urllib python3-email nftables-json
# اختیاری ولی بسیار توصیه‌شده برای دیتابیس OUI:
opkg install arp-scan
```

> **نکته:** اگر از `install-lan-traffic-web.sh` استفاده کنید، نصب پکیج‌های مورد نیاز پنل وب به‌صورت خودکار تشخیص داده شده و در صورت تأیید شما نصب می‌شوند. همچنین نصب ربات تلگرام (`/opt/tg-router-bot/state.json`) برای کارکرد پنل وب اجباری نیست و پنل وب به‌تنهایی هم بر پایه `/tmp/dhcp.leases` و `hostapd` دستگاه‌ها را شناسایی می‌کند.

---

### بخش اول: نصب سریع پنل وب (`lan-traffic-web`) با اسکریپت نصب‌کننده

اسکریپت `install-lan-traffic-web.sh` تمام فایل‌های فرانت‌اند و بک‌اند را به‌صورت فشرده داخل خود دارد، آی‌پی روتر، اینترفیس LAN و پورت DNS سرویس Passwall2 (مثل `2004`) را به‌طور خودکار شناسایی می‌کند و سرویس `procd` را می‌سازد.

۱. فایل `install-lan-traffic-web.sh` را به روتر منتقل کنید (مثلاً از کامپیوتر به `/tmp/` روتر):
```sh
scp -O install-lan-traffic-web.sh root@192.168.10.1:/tmp/
```
*(اگر آی‌پی روتر شما `192.168.1.1` است، آدرس را متناسب تغییر دهید؛ در کلاینت‌های OpenSSH جدید روی OpenWrt استفاده از `-O` برای SCP بسیار سازگارتر است.)*

۲. از طریق SSH وارد روتر شوید و نصب‌کننده را اجرا کنید:

- **حالت تعاملی (پیشنهادی برای اولین نصب):**
```sh
ssh root@192.168.10.1
sh /tmp/install-lan-traffic-web.sh
```
در این حالت آی‌پی، پورت پنل (پیش‌فرض `8080`)، پورت DNS بالادستی (`2004` برای Passwall2 یا `53` برای `dnsmasq`) و نام کاربری از شما پرسیده می‌شود. اگر رمز عبور را خالی بگذارید، یک **رمز عبور تصادفی امن تولید و در پایان نصب به شما نمایش داده می‌شود**.

- **حالت غیرتعاملی (با پارامتر دلخواه):**
```sh
sh /tmp/install-lan-traffic-web.sh -y --user admin --password 'YourStrongPassword'
```

- **گزینه‌های کامل نصب‌کننده:**
  - `-y, --yes`: قبول تنظیمات پیش‌فرض شناسایی‌شده بدون پرسش
  - `--ip <IP>`: آی‌پی LAN روتر برای Listen کردن پنل وب
  - `--port <PORT>`: پورت داشبورد وب (پیش‌فرض: `8080`)
  - `--iface <IFACE>`: نام اینترفیس بریج داخلی (پیش‌فرض: تشخیص خودکار یا `br-lan`)
  - `--upstream-ip <IP>` / `--upstream-port <PORT>`: آی‌پی و پورت DNS بالادستی (پیش‌فرض `127.0.0.1:2004` در صورت فعال بودن Passwall2، یا `7913` برای Passwall، یا `53`)
  - `--user <USERNAME>` / `--password <PASSWORD>`: نام کاربری و رمز ورود به داشبورد (رمز عبور با PBKDF2-SHA256 در `config.json` ذخیره می‌شود)
  - `--tz <MINUTES>`: اختلاف منطقه زمانی بر حسب دقیقه (پیش‌فرض `210` برای ایران `+03:30`)
  - `--uninstall`: توقف سرویس، پاک‌سازی جداول `nftables` و حذف برنامه

۳. پس از نصب، در مرورگر دستگاه متصل به روتر به آدرس زیر بروید:
```text
http://<ROUTER_LAN_IP>:8080
```

#### نصب دستی پنل وب (بدون اسکریپت تک‌فایلی)
اگر مایل هستید مستقیماً فایل‌های پوشه `lan-traffic-web/` را تغییر دهید و نصب کنید:
```sh
ssh root@192.168.10.1 "mkdir -p /opt/lan-traffic-web/static"
scp -O -r lan-traffic-web/app.py lan-traffic-web/static root@192.168.10.1:/opt/lan-traffic-web/
scp -O lan-traffic-web/config.example.json root@192.168.10.1:/opt/lan-traffic-web/config.json
scp -O lan-traffic-web/lan-traffic-web.init root@192.168.10.1:/etc/init.d/lan-traffic-web
```
سپس روی روتر:
```sh
chmod 755 /etc/init.d/lan-traffic-web
chmod 600 /opt/lan-traffic-web/config.json
# رمز پیش‌فرض config.example.json برابر با changeme است؛ حتماً هش جدید بسازید و جایگزین کنید:
python3 -c 'import hashlib, secrets; p=input("New password: "); s=secrets.token_hex(16); print(f"pbkdf2_sha256${s}$"+hashlib.pbkdf2_hmac("sha256", p.encode(), s.encode(), 120000).hex())'
vi /opt/lan-traffic-web/config.json
/etc/init.d/lan-traffic-web enable
/etc/init.d/lan-traffic-web start
```

---

### بخش دوم: نصب و راه‌اندازی ربات تلگرام (`tg-router-bot`)

۱. در تلگرام به `@BotFather` پیام دهید، دستور `/newbot` را بزنید و **Bot Token** را دریافت کنید.
۲. شناسه عددی چت تلگرام خود (`chat_id`) را مثلاً از `@userinfobot` بگیرید تا فقط شما دسترسی کنترل ربات را داشته باشید.
۳. فایل‌های ربات را به روتر منتقل کنید:
```sh
ssh root@192.168.10.1 "mkdir -p /opt/tg-router-bot"
scp -O tg-router-bot/bot.py root@192.168.10.1:/opt/tg-router-bot/
scp -O tg-router-bot/config.example.json root@192.168.10.1:/opt/tg-router-bot/config.json
scp -O tg-router-bot/tg-router-bot.init root@192.168.10.1:/etc/init.d/tg-router-bot
```
۴. تنظیم فایل `/opt/tg-router-bot/config.json` روی روتر و قرار دادن توکن واقعی و `allowed_chat_ids`:
```sh
vi /opt/tg-router-bot/config.json
chmod 600 /opt/tg-router-bot/config.json
chmod 755 /etc/init.d/tg-router-bot
/etc/init.d/tg-router-bot enable
/etc/init.d/tg-router-bot start
```
۵. در تلگرام ربات خود را باز کنید و `/start` را بفرستید.

---

### بخش سوم: اجرای اسکریپت اصلاح نشت WAN/VPN (`fix_wan_vpn.sh`)

اگر از Passwall2 روی روتر OpenWrt استفاده می‌کنید و هنگام اتصال کابل WAN دچار نشت IPv6، تداخل `wan`/`wwan` یا مشکل DNS هستید:
1. مطمئن شوید کابل مودم اینترنت به **پورت WAN (علامت کُره زمین در روترهایی مثل Google WiFi)** متصل است، نه پورت LAN (`<...>`).
2. در صورت نداشتن اینترفیس `wwan`، خطوط مربوط به `network.wwan` را با تنظیمات شبکه خود تطبیق دهید یا حذف کنید.
3. اسکریپت را اجرا کنید:
```sh
scp -O fix_wan_vpn.sh root@192.168.10.1:/tmp/
ssh root@192.168.10.1 "sh /tmp/fix_wan_vpn.sh"
```

---

### 🔍 عیب‌یابی و بررسی سلامت سرویس‌ها
```sh
# مشاهده لاگ‌های هر دو سرویس
logread -e lan-traffic-web
logread -e tg-router-bot
logread -e python3

# بررسی پورت‌های در حال گوش دادن (پنل 8080، پروکسی DNS روی 5355، و Passwall2 روی 2004)
ss -tuln

# بررسی قوانین فعال مسدودکننده سایت و محدودیت سرعت در هسته
nft list table inet lan_blocker
nft list table netdev lan_shaper

# وضعیت اجرای سرویس‌ها
/etc/init.d/lan-traffic-web status
/etc/init.d/tg-router-bot status
```

---

## 📄 متن‌باز بودن و مجوز انتشار (Open Source)

این پروژه به‌صورت **کاملاً متن‌باز (Open Source)** و تحت مجوز **[MIT License](LICENSE)** منتشر شده است. استفاده، بررسی کد، شخصی‌سازی و مشارکت (Pull Request / Issue) برای همه آزاد است.

</div>

---

<a id="en"></a>

# OpenWrt Inspector — Open-Source LAN Monitor, Wildcard Blocker & Router Control Suite

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Open Source](https://img.shields.io/badge/Open%20Source-100%25-brightgreen.svg)](#)
[![Platform](https://img.shields.io/badge/Platform-OpenWrt%20(Python%203%20%2B%20nftables)-orange.svg)](#)

## 🌐 What Is OpenWrt & Centralized VPN Routing (VLESS + Passwall2 + Xray)?

### 1. What OpenWrt Does
**OpenWrt** is an open-source Linux operating system for embedded network devices and Wi-Fi routers (such as Google WiFi, TP-Link, Xiaomi, GL.iNet, etc.). Replacing stock vendor firmware with OpenWrt turns your router into a full Linux network gateway with kernel-level control over:
- **Multi-WAN Routing & Failover:** Combining wired Ethernet (`wan`), wireless client/repeater (`wwan`), and USB/LTE uplinks with deterministic route `Metric` priorities.
- **Kernel Firewall & Traffic Control (`nftables` / `fw4`):** L2 (`netdev`) and L3/L4 (`inet`) filtering, transparent proxying (`TPROXY` / `REDIRECT`), and per-MAC packet rate shaping.
- **Centralized DNS & DHCP (`dnsmasq` / `odhcpd`):** Full ownership of LAN IP assignment, anti-poisoning DNS resolution, and network-wide filtering.
- **Background Daemons (`procd`):** Running lightweight custom services with direct access to raw sockets (`cBPF`), `nf_conntrack`, and `ubus`.

### 2. Centralized Proxy Gateway (VLESS + Passwall2 + Xray)
Instead of installing and maintaining VPN apps on every single phone, laptop, Smart TV, gaming console, or IoT device (many of which cannot run VLESS/Xray clients at all), a **centralized OpenWrt gateway** establishes one encrypted proxy tunnel at the router level:
- **Passwall2 + Xray-core** connects to your upstream proxy node (**VLESS + Reality**, **VLESS + WS + TLS**, **Trojan**, etc.).
- **Transparent Proxy (`TPROXY`)** intercepts LAN client traffic on `br-lan` via `nftables` and routes it through Xray, while Passwall2's DNS resolver (typically `127.0.0.1:2004`) prevents ISP DNS poisoning.
- Every client joining your Wi-Fi or Ethernet LAN receives **unfiltered, encrypted internet automatically** without any client-side configuration.

### 3. Why Centralized OpenWrt Gateways Need This Project
Running a centralized Passwall2/VLESS gateway in real life reveals two major gaps:
1. **WAN / IPv6 / DNS VPN Leaks (`fix_wan_vpn.sh`):**
   - Stock OpenWrt setups often enable `wan6` + `odhcpd` IPv6 distribution while `ipv6_tproxy='0'` in Passwall2 — causing modern phones/OSes to prefer IPv6 and bypass the VPN completely.
   - Equal `metric` (`0`) on `wan` and `wwan` sharing the same upstream modem subnet (`192.168.1.0/24`) breaks routing and Passwall2 hotplug hooks.
   - `peerdns=1` pulls poisoned ISP DNS servers that return fake IPs (e.g., `10.10.34.34`), triggering `dnsmasq` `possible DNS-rebind attack detected` drops.
   - Plugging the modem into the LAN port instead of the WAN port (e.g., `<...>` vs globe port on Google WiFi Gale) bridges traffic at Layer 2 and bypasses firewall + Passwall2 altogether.
2. **Visibility, Device Identification, Filtering & Bandwidth Control (`lan-traffic-web` & `tg-router-bot`):**
   - Knowing *exactly* which devices are connected (beyond generic hostnames or randomized Wi-Fi MACs), which websites each device visits, how much upload/download traffic each site consumes, blocking wildcard domains reliably (even against DoH/DoT/Private Relay), and enforcing per-device speed caps or internet cut-offs **without breaking Passwall2 `TPROXY`**.

**OpenWrt Inspector** is **100% Open Source (MIT License)** and relies strictly on **Python 3 standard library + Linux kernel `cBPF` + `nf_conntrack` + `nftables` + OpenSSL `libcrypto`** — no pip packages or heavy runtime dependencies required.

---

## ✨ Implemented Modules & Capabilities

### 1. `lan-traffic-web` — Web Dashboard, Wildcard Blocker & Bandwidth Shaper
Implemented in [lan-traffic-web/app.py](lan-traffic-web/app.py) and [lan-traffic-web/static/](lan-traffic-web/static/) with a standalone one-file installer ([install-lan-traffic-web.sh](install-lan-traffic-web.sh)):

- **Zero-Copy Kernel `cBPF` Passive Sniffer (`TrafficSniffer`):**
  - Attaches a compiled cBPF filter to `AF_PACKET` on `br-lan` (`SO_ATTACH_FILTER`) so bulk encrypted packets are dropped in kernel space, forwarding only metadata handshakes:
    - **DNS** queries (`UDP/53` IPv4 & IPv6)
    - **HTTPS TLS `ClientHello` SNI** (`TCP/443`, including multi-segment frames & post-quantum `X25519MLKEM768` ClientHellos)
    - **QUIC Initial SNI** (`UDP/443`, RFC 9001 v1 & v2 decrypted in-memory via `ctypes` calling `libcrypto.so.3` AES-128-ECB/GCM + HKDF)
    - **HTTP `Host` headers** (`TCP/80`)
- **Per-Device & Per-Site Byte Accounting (`FlowByteTracker`):**
  - Enables `net.netfilter.nf_conntrack_acct=1` and polls `/proc/net/nf_conntrack` every ~4s, attributing upload/download (`tx_bytes`/`rx_bytes`) deltas to hosts mapped from SNI/HTTP/DNS answers and PTR fallback.
- **Wildcard Domain Blocker & Anti-Bypass (`BlockManager` + `DNSFilterProxy`):**
  - Global (`all`) or per-device MAC wildcard patterns (`*.porn.*`, `*casino*`, `tiktok.com`).
  - Dual-stack IPv4/IPv6 UDP+TCP DNS sinkhole proxy on port `5355` (via `nftables` `inet lan_blocker` `dstnat -5` redirect) returning `NXDOMAIN` for blocked domains while forwarding allowed queries upstream (Passwall2 `127.0.0.1:2004` or `53`).
  - Blocks DoT (`853`) and known DoH / Apple iCloud Private Relay endpoints (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`, `mask.icloud.com`, etc.) for targeted MACs.
  - Resolves non-shared-CDN target IPs (safely skipping Cloudflare/Fastly/Google shared CDN ranges) into `nftables` timeout sets and injects raw Ethernet/IPv4 TCP `RST/ACK` frames on active HTTP/HTTPS matches.
- **Per-Device Kill-Switch & Speed Limiter (`DevicePolicyManager`):**
  - Enforces full internet block or per-device download/upload rate limits (`64 Kbps` – `1,000,000 Kbps`) via `nftables` `table netdev lan_shaper` at L2 (`br-lan` ingress/egress by MAC).
  - Remains effective across Passwall2/Xray `TPROXY`, IPv6, and DHCP IP changes while preserving ARP/NDP/DHCP and router admin access (`22`, `8080`).
- **Flash-Safe SQLite WAL Storage (`TrafficStore`) & Auth:**
  - Batched SQLite WAL flushes every 12s + automatic 14-day retention pruning.
  - Persian RTL responsive UI with Dark/Light mode, Sites/Timeline views, CSV export (`/api/export.csv`), PBKDF2-SHA256 auth (120k iterations), `HttpOnly` sessions, and per-IP login rate limiting.

### 2. `tg-router-bot` — Telegram Network Monitor & 5-Layer Fingerprinter
Implemented in [tg-router-bot/bot.py](tg-router-bot/bot.py):
- Monitors Wi-Fi (`ubus call hostapd.* get_clients` / `iw dev`) and wired (`br-lan` carrier + `ip neigh`) devices with configurable connect/disconnect grace timers (`6s` Wi-Fi, `30s` wired).
- **5-Layer Identification Engine:**
  1. DHCP leases & UCI static hosts (`/tmp/dhcp.leases`, `uci show dhcp`)
  2. IEEE OUI vendor DB (`/usr/share/arp-scan/ieee-oui.txt`) + randomized MAC detection
  3. Kernel `cBPF` passive sniffer (`DHCPv4` Opt 12/55/60/81, `mDNS/Bonjour` TXT records, `SSDP/UPnP` XML fetch, passive DNS ecosystem brand profiling, plaintext HTTP `User-Agent` extraction)
  4. Active non-intrusive LAN discovery (`62078` Apple lockdownd, `8008` Google Cast `eureka_info`, `UDP 137` NetBIOS, `mDNS`, `SSDP M-SEARCH`, printer/SMB/ADB/RTSP port hints)
  5. Built-in `APPLE_PRODUCT_MAP` + `ANDROID_MODEL_MAP` + custom `/rename` aliases persisted to `state.json` (shared automatically with `lan-traffic-web`)
- **Telegram Commands:** `/start`, `/stop`, `/devices`, `/history`, `/info`, `/rename`, `/status`, `/help`.

### 3. `fix_wan_vpn.sh` — Passwall2 WAN/WWAN Leak & Routing Fix
- Backs up `/etc/config/network` and `/etc/config/dhcp`, sets `wan` metric `10` & `wwan` metric `20`, disables `peerdns` (sets `1.1.1.1` / `8.8.8.8`), disables `wan6` and LAN IPv6 (`dhcpv6`/`ra`), and restarts `network`, `odhcpd`, `dnsmasq`, and `passwall2`.

---

## 📁 Repository Layout

```text
openwrt-inspector/
├── README.md                        # Bilingual documentation (Persian RTL + English)
├── LICENSE                          # MIT License
├── .gitignore                       # Ignores live config.json, state.json, *.db*
├── .gitattributes                   # Enforces LF line endings for OpenWrt scripts
├── fix_wan_vpn.sh                   # WAN/WWAN metric, DNS & IPv6 leak fix for Passwall2
├── install-lan-traffic-web.sh       # Standalone installer with embedded archive payload
├── lan-traffic-web/
│   ├── app.py                       # Main web inspector, DNS sinkhole, blocker & shaper
│   ├── config.example.json          # Template config (fallback password: changeme)
│   ├── lan-traffic-web.init         # OpenWrt procd init script
│   └── static/                      # RTL HTML/CSS/JS frontend dashboard
└── tg-router-bot/
    ├── bot.py                       # Telegram network bot & 5-layer device fingerprinter
    ├── config.example.json          # Template config (replace bot_token & allowed_chat_ids)
    └── tg-router-bot.init           # OpenWrt procd init script
```

---

## 🚀 Installation Guide (OpenWrt)

### Prerequisites
Install Python 3 standard modules and `nftables-json` on your OpenWrt router:

```sh
# OpenWrt 24.10 / 25.x (apk):
apk update
apk add python3 python3-sqlite3 python3-ctypes python3-logging python3-urllib python3-email nftables-json
apk add arp-scan   # Optional, recommended for IEEE OUI vendor lookup in tg-router-bot

# OpenWrt 22.03 / 23.05 (opkg):
opkg update
opkg install python3 python3-sqlite3 python3-ctypes python3-logging python3-urllib python3-email nftables-json
opkg install arp-scan
```

### 1. Install `lan-traffic-web` (Recommended Standalone Installer)
```sh
scp -O install-lan-traffic-web.sh root@192.168.10.1:/tmp/
ssh root@192.168.10.1 "sh /tmp/install-lan-traffic-web.sh"
```
- The installer auto-detects `br-lan`, router LAN IP, and upstream DNS (`2004` for Passwall2, `7913` for Passwall, or `53`).
- If `--password` is omitted, a secure random 14-character admin password is auto-generated and printed once at the end of installation.
- Non-interactive example:
```sh
sh /tmp/install-lan-traffic-web.sh -y --user admin --password 'YourStrongPassword'
```
- Uninstall:
```sh
sh /tmp/install-lan-traffic-web.sh --uninstall
```
- Open the dashboard in a LAN browser: `http://<ROUTER_LAN_IP>:8080`.

### 2. Install `tg-router-bot`
1. Create a bot via `@BotFather` and note your Telegram `chat_id`.
2. Copy files to `/opt/tg-router-bot` and `/etc/init.d/tg-router-bot`:
```sh
ssh root@192.168.10.1 "mkdir -p /opt/tg-router-bot"
scp -O tg-router-bot/bot.py root@192.168.10.1:/opt/tg-router-bot/
scp -O tg-router-bot/config.example.json root@192.168.10.1:/opt/tg-router-bot/config.json
scp -O tg-router-bot/tg-router-bot.init root@192.168.10.1:/etc/init.d/tg-router-bot
```
3. Edit `/opt/tg-router-bot/config.json` with your `bot_token` and `allowed_chat_ids`, then enable and start:
```sh
chmod 600 /opt/tg-router-bot/config.json
chmod 755 /etc/init.d/tg-router-bot
/etc/init.d/tg-router-bot enable
/etc/init.d/tg-router-bot start
```

### 3. Apply `fix_wan_vpn.sh` (Optional for Passwall2 WAN/WWAN Setups)
Ensure your upstream modem cable is connected to the router's **WAN** port, inspect `fix_wan_vpn.sh` (remove or adjust `network.wwan` lines if you do not have a backup wireless client interface), and run:
```sh
scp -O fix_wan_vpn.sh root@192.168.10.1:/tmp/
ssh root@192.168.10.1 "sh /tmp/fix_wan_vpn.sh"
```

---

## 📄 Open Source & License

This project is **100% Open Source** and licensed under the **[MIT License](LICENSE)**. Contributions, bug reports, and pull requests are welcome.
