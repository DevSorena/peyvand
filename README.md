<div align="center">

# پیوند | Peyvand Tunnel

**تونل تطبیقی و ضدسانسور با هستهٔ Rust**

[![Release](https://img.shields.io/github/v/release/DevSorena/peyvand)](https://github.com/DevSorena/peyvand/releases/latest)
[![License](https://img.shields.io/github/license/DevSorena/peyvand)](LICENSE)
[![Stars](https://img.shields.io/github/stars/DevSorena/peyvand)](https://github.com/DevSorena/peyvand/stargazers)

آخرین نسخه: **v0.49.0** · مجوز: **MIT** · کانال تلگرام: [t.me/nullroutedev](https://t.me/nullroutedev)

</div>

---

## پیوند چیست؟

پیوند یک تونل رمزنگاری‌شده است که روی دو سرور لینوکس اجرا می‌شود: یک سرور **ایران (Entry)** و یک سرور **خارج (Exit)**. کاربر به سرور ایران وصل می‌شود، ترافیک از داخل تونل رمزنگاری‌شدهٔ Noise_IK به سرور خارج می‌رسد و از آنجا به اینترنت آزاد می‌رود.

تفاوت پیوند با تونل‌های معمولی این است که به یک پروتکل ثابت تکیه نمی‌کند. ده‌ها حامل (carrier) مختلف دارد، همه را روی مسیر واقعی شما تست می‌کند، بهترین را انتخاب می‌کند و وقتی مسیر خراب، کند یا یخ‌زده شد، خودش به حامل سالم بعدی سوییچ می‌کند.

```text
گوشی / لپ‌تاپ
      │  SOCKS5 روی 127.0.0.1:1080  یا  پورت فوروارد
      ▼
سرور ایران   =  Entry     (ورودی)
      │  تونل رمزشده Noise_IK روی بهترین حاملِ تست‌شده
      ▼
سرور خارج    =  Exit      (خروجی)
      │
      ▼
اینترنت آزاد
```

نقش سوم اختیاری است: **Bridge**، فقط وقتی ایران مستقیم به خارج نمی‌رسد.

## تازه‌های v0.49.0

- **تانل IPv6 GRE + FRP داخل خود باینری:** دستور `peyvand g6` (iran/join/show/apply/status/doctor/remove) حالا در سورس اصلی است؛ لینک GRE6 با آدرس داخلی 10.66.x و FRP با tcpMux خاموش.
- **پروب یخ‌زدگی مستقل:** `peyvand freeze-probe HOST:PORT` با ۶۴ کیلوبایت دادهٔ واقعی در هر دو جهت، نقطهٔ دقیق توقف داده را گزارش می‌کند؛ سمت مقابل با `peyvand freeze-serve` اجرا می‌شود.
- **تشخیص ECH:** `peyvand ech-check DOMAIN` بررسی می‌کند دامنه در رکورد HTTPS خود کانفیگ ECH منتشر کرده یا نه (پنهان شدن SNI از DPI).
- **تست فرگمنت ClientHello:** `peyvand frag-test HOST:PORT --sni NAME` نشان می‌دهد شکستن هندشیک TLS داخل SNI فیلتر را دور می‌زند یا نه.
- **برنامهٔ پرش پورت UDP:** `peyvand hop-plan --secret HEX` جدول قطعی پرش پورت را از راز مشترک می‌سازد تا دو سمت بدون سیگنال اضافه هماهنگ باشند.
- **رفع باگ:** دستور ناشناخته دیگر با کد خروج صفر موفق نشان داده نمی‌شود و `--help` واقعی اضافه شد؛ ناهماهنگی نسخهٔ باینری/منیجر رفع و نصب از سورس با `--features full` هماهنگ شد.

## تازه‌های v0.48.0

این نسخه شامل تمام تغییرات v0.46 و v0.47 هم هست.

### 🧊 تشخیص یخ‌زدگی بعد از Handshake

بعضی فیلترها Handshake را عبور می‌دهند اما بعد از چند کیلوبایت اتصال را بی‌صدا متوقف یا به‌شدت کند می‌کنند. حالا:

- پس از Handshake، **۶۴ کیلوبایت داده در هر دو جهت** به‌صورت واقعی جابه‌جا می‌شود و توقف اتصال با حجم دقیق گزارش می‌شود.
- در Path Test، کریری که واقعاً داده عبور می‌دهد بالاتر از کریر سریع‌تر اما یخ‌زده قرار می‌گیرد.
- نگهبان تونل فعال فقط پس از **۲ توقف پیاپی** و به شرطی که کریر جایگزین داده رد کند، سوییچ می‌کند.
- لینک‌ها و حامل‌های Mux کریر یخ‌زده تمیز بسته می‌شوند و استریم‌های قابل‌ازسرگیری به کریر سالم منتقل می‌شوند.
- اتصال‌های پس‌زمینه دیگر یک‌جا باز نمی‌شوند و با فاصله‌گذاری تصادفی پخش می‌شوند تا اثرانگشت کم شود.

> برای فعال شدن این قابلیت، سرور Exit هم باید روی نسخهٔ 0.48 باشد.

### 🌐 تانل IPv6 GRE + FRP

برای شرایطی که IPv4 بین دو سرور محدود است اما مسیر IPv6 باز است:

- راه‌اندازی سمت خارج با یک رشتهٔ اتصال: `peyvand g6`
- اندازه‌گیری خودکار MTU و نگهبان (Watchdog) برای بازسازی لینک ساکت
- اجرای FRP روی لینک با TLS دوطرفه و گواهی پین‌شده؛ هر کاربر یک اتصال مستقل با tcpMux خاموش
- افزودن لینک IPv6 به استخر Entry برای مدیریت خودکار کل تانل توسط Autopilot
- دستورهای `g6 show` و `g6 apply` و بازگردانی خودکار لینک‌ها بعد از restore و update
- منوی اختصاصی با کلید `g` در منیجر، همراه با نصب‌کنندهٔ FRP و بررسی SHA-256

### 🧠 Autopilot هوشمندتر

- پروب پایداری: هر کریر ۳ بار سنجیده می‌شود و کریرهای ناپایدار عقب می‌افتند.
- اگر تونل وسط تست مسیر خودش برگردد، سوییچ اضافه انجام نمی‌شود.
- قطعی کامل از سقف سوییچ روزانه کم نمی‌کند و تونلی که از ابتدا بلاک بوده پس از ۳ برابر آستانهٔ عادی اقدام می‌کند.
- وضعیت «قبلاً بالا بوده» پس از ری‌استارت حفظ می‌شود و فقط با لینک واقعی ثبت می‌شود.
- هشدار تکراری یک خطا تا ۶ ساعت دوباره ارسال نمی‌شود و اگر مسیر مستقیم فیلتر باشد، هشدار تلگرام از طریق SOCKS خود تونل ارسال می‌گردد.

### 🛠 رفع باگ‌ها

- رفع بریدگی متن در منوها و تنظیم پویای عرض کادرها متناسب با پنجرهٔ ترمینال
- رفع بسته شدن کل منیجر هنگام ویرایش تنظیمات با شماره
- رفع حلقهٔ بی‌نهایت منوها پس از قطع ناگهانی SSH
- رفع گم شدن هشدار «تونل برگشت» به دلیل محدودیت ارسال (Rate Limit)
- رفع تغییر توکن و قطع سمت خارج هنگام اجرای مجدد `g6 iran`
- افزودن گزینهٔ `PEYVAND_FRP_TCPMUX=off` برای مسیرهای پرافت

## نصب سریع

روی **هر دو سرور** (ایران و خارج) با کاربر root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/DevSorena/peyvand/main/install.sh)
```

اسکریپت نصب، باینری `peyvand` و ابزارهای `peyvand-manager` و `peyvand-tui` را در `/usr/local/bin/` می‌گذارد. برای تنظیم اختیاری هسته (BBR و بافر سوکت) با امکان برگشت:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/DevSorena/peyvand/main/install.sh) --tune
bash <(curl -fsSL https://raw.githubusercontent.com/DevSorena/peyvand/main/install.sh) --revert-tune
```

بررسی نصب:

```bash
peyvand version
peyvand-manager version
```

دانلود مستقیم و یادداشت انتشار: [Releases](https://github.com/DevSorena/peyvand/releases/latest)

## راه‌اندازی

### روش پیشنهادی: ویزارد خودکار

روی هر سرور منیجر را اجرا کنید:

```bash
peyvand-manager
```

از گزینهٔ **1) Setup Wizard** استفاده کنید؛ ستاپ تمام‌خودکار است و همهٔ روش‌ها را روی مسیر واقعی تست می‌کند. برای تست اتصال دو سرور و ستاپ یک‌کلیکی هم گزینهٔ **3) 2-Server Conn Test → 1-Click Auto-Setup** وجود دارد.

در پایان ستاپ، بهترین مسیر اصلی، مسیر بکاپ از خانوادهٔ متفاوت و استخر رتبه‌بندی‌شدهٔ کریرها پیکربندی می‌شود و Autopilot فعال می‌گردد.

### روش دستی

روی هر سرور یک جفت کلید جدا بسازید:

```bash
peyvand keygen
peyvand secret   # راز استتار (Camo)؛ یک بار بسازید و روی هر دو سرور یکسان بگذارید
```

سرور خارج (Exit):

```bash
sudo peyvand exit \
  --listen 0.0.0.0:4440 \
  --key "EXIT_PRIVATE" \
  --allow "ENTRY_PUBLIC"
```

حالت پیشنهادی برای ایران، با Camo و SBS-X:

```bash
sudo peyvand exit \
  --listen 0.0.0.0:443 \
  --sbsx-listen 0.0.0.0:4443 \
  --key "EXIT_PRIVATE" \
  --allow "ENTRY_PUBLIC" \
  --camo-secret "CAMO_SECRET_HEX" \
  --camo-fallback "example.com:443"
```

سرور ایران (Entry):

```bash
sudo peyvand entry \
  --key "ENTRY_PRIVATE" \
  --exit-pub "EXIT_PUBLIC" \
  --exit HOST:PORT \
  --socks 127.0.0.1:1080 \
  --autopilot
```

کلید خصوصی هر سرور فقط روی همان سرور می‌ماند. کلید عمومی را به سرور مقابل می‌دهید: `--allow` روی Exit می‌گوید فقط این Entry حق ورود دارد و `--exit-pub` روی Entry می‌گوید فقط به این Exit وصل شو.

برای اجرای دائمی بعد از ریبوت، سرویس systemd را از داخل منیجر بسازید تا تنظیمات در `/etc/peyvand/` ذخیره و با `Restart=always` اجرا شود.

## حامل‌ها (Carriers)

پیوند ده‌ها روش انتقال دارد و همه در تست اتصال و Autopilot ثبت شده‌اند. مهم‌ترین خانواده‌ها:

| خانواده | حامل‌ها | کاربرد |
| --- | --- | --- |
| روزمره | `tcp`، `udp`، `ws`، `wss`، `ssh`، `ktunnel`، `auto` | مسیرهای عادی و سریع |
| ضد DPI | `sarab`، `shabnam`، `sangar`، `sadaf`، `nafas`، `peygham`، `spoof`، Camo | وقتی فیلتر روی شکل ترافیک حساس است |
| چندمسیره و بقا | `zalzal`، `tufan`، `sbsx`، `badsaba` | قطع UDP، بلک‌اوت و شرایط جنگی؛ BADSABA روی DNS TXT کار می‌کند |
| رله‌ها | `gost` و `peyvand-gost-relay-*`، `frp-*`، Backhaul | رلهٔ TLS/WSS/QUIC/gRPC/H2/KCP و FRP پیشرفته |
| کرنل و کلاسیک | GRE، IPIP، GRETAP، VXLAN، GENEVE، SIT، L2TPv3، WireGuard، IPv6 GRE + FRP | تونل‌های کرنل لینوکس از طریق LTM و `peyvand g6` |

لیست کامل و قابلیت هر حامل:

```bash
peyvand transports
```

## Autopilot چطور کار می‌کند؟

1. **تست واقعی:** هر کریر با Handshake واقعی Noise_IK و جابه‌جایی داده سنجیده می‌شود؛ تأخیر، جیتر، افت بسته، پایداری و سرعت اندازه‌گیری می‌شود.
2. **رتبه‌بندی:** بهترین مسیر اصلی و یک بکاپ از خانوادهٔ متفاوت انتخاب می‌شود تا یک نوع فیلتر هر دو را از کار نیندازد.
3. **پایش مداوم:** سلامت و کیفیت تونل فعال و مسیرهای ذخیره پیوسته بررسی می‌شود؛ افت کیفیت تأییدشده، یخ‌زدگی بعد از Handshake و قطعی کامل از هم تشخیص داده می‌شوند.
4. **سوییچ امن:** سوییچ با محدودیت‌های ضد نوسان (cooldown، سقف روزانه، dwell) انجام می‌شود و بعد از سوییچ، سالم بودن مسیر جدید با دادهٔ واقعی تأیید می‌گردد.
5. **خودترمیمی:** اگر همهٔ کریرها جواب بدهند اما نشست رمزنگاری گیر کرده باشد، Autopilot خودش را ریست و دوباره بهترین مسیر را انتخاب می‌کند.
6. **حافظه:** کیفیت مسیرها در طول زمان یاد گرفته می‌شود و در انتخاب‌های بعدی اثر دارد.

وضعیت و تاریخچه:

```bash
peyvand status
peyvand brief
peyvand autopilot
peyvand health
peyvand flight-report
```

## ابزارهای مدیریت

- **`peyvand-manager`** — منوی کامل مدیریت: ستاپ، تست اتصال، انتخاب تونل، استخر کریرها، Autopilot، رله‌های Gost و FRP، تونل IPv6 با کلید `g`، بکاپ/بازیابی، آپدیت و حذف.
- **`peyvand-tui`** یا `peyvand ui` — داشبورد زندهٔ ترمینال با وضعیت تونل، کریر فعال و معیارهای لحظه‌ای.
- **`peyvand tunnels`** — مدیریت تونل‌های کلاسیک کرنل و Peyvand Light (LTM).
- **ربات تلگرام** — کنترل و هشدار از تلگرام فقط برای چت‌های ادمین:

```bash
peyvand tgbot --token T --admin CHAT_ID
```

- **بکاپ رمزنگاری‌شدهٔ تنظیمات:**

```bash
peyvand backup run|list|verify|restore
```

## دستورهای پرکاربرد

```bash
peyvand keygen                 # ساخت جفت کلید + کد بررسی + اثرانگشت SHA-256
peyvand secret                 # ساخت راز استتار
peyvand transports             # لیست حامل‌ها و قابلیت‌ها
peyvand status                 # وضعیت زندهٔ سرویس
peyvand health                 # بررسی سه‌لایه: سرویس + نشست + داده
peyvand pathtest serve|run     # تست انتها‌به‌انتهای چندحاملی و بنچمارک
peyvand pool status            # وضعیت استخر چند Exit
peyvand forward add|ls|rm      # مدیریت پورت فوروارد روی Entry در حال اجرا
peyvand up | down [role]       # روشن/خاموش کردن سرویس‌های systemd
peyvand doctor                 # بررسی آمادگی هاست، ساعت و باینری
peyvand ops doctor|tune        # تنظیم کرنل (BBR/FQ/MTU) و بررسی آمادگی تونل
```

راهنمای کامل همهٔ دستورها و فلگ‌ها:

```bash
peyvand --help
```

## پیش‌نیازها

- دو سرور لینوکس (Ubuntu 22.04 یا 24.04 راحت‌تر است) با پردازندهٔ `amd64` یا `arm64`
- دسترسی root روی هر دو سرور و systemd
- حداقل سخت‌افزار برای تست: ۱ هسته و ۵۱۲ مگابایت رم برای هر سرور
- اختلاف ساعت دو سرور کمتر از حدود ۲ دقیقه
- باز بودن پورت Exit از ایران به خارج (مثلاً 443 یا 4443؛ برای BADSABA پورت 53 UDP)

## امنیت

- کلید خصوصی را هرگز در چت، اسکرین‌شات یا گیت‌هاب نگذارید.
- رازها را می‌توانید به‌جای آرگومان، از متغیر محیطی بدهید: `PEYVAND_KEY` و `PEYVAND_CAMO_SECRET`.
- مدل تهدید و جزئیات امنیتی: [SECURITY.md](SECURITY.md) و [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)

## ساخت از سورس

```bash
sudo apt update
sudo apt install -y curl ca-certificates build-essential pkg-config unzip python3
# Rust 1.85+ لازم است؛ اگر ندارید: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

git clone https://github.com/DevSorena/peyvand.git
cd peyvand
cargo build --release --locked --features full
sudo install -m 0755 target/release/peyvand /usr/local/bin/peyvand
sudo install -m 0755 scripts/peyvand-manager /usr/local/bin/peyvand-manager
sudo install -m 0755 scripts/peyvand-tui /usr/local/bin/peyvand-tui
```

## مستندات

- [مشخصات فنی](docs/SPEC.md)
- [تنظیمات پیشرفته](docs/ADVANCED-FA.md)
- [مستندات SARAB و BADSABA](docs/SARAB_BADSABA_FA.md)
- [پروتکل SBS-X](docs/SBSX_PROTOCOL_FA.md)
- [مجموعهٔ تونل‌سازی پیوند](docs/PEYVAND_TUNNELING_SUITE.md)
- [تغییرات نسخه‌ها](CHANGELOG.md)

## English (short)

Peyvand is an adaptive, censorship-resistant tunnel written in Rust. It runs on two Linux servers: an Entry inside the censored network and an Exit outside it. Traffic is carried over an encrypted Noise_IK session, and Peyvand continuously tests dozens of carriers (TCP/UDP/WS/WSS/SSH, anti-DPI carriers such as SARAB, SHABNAM, SANGAR, SADAF, NAFAS and PEYGHAM, multi-path ZALZAL/TUFAN, radio-style SBS-X, DNS-based BADSABA, Gost and FRP relays, kernel tunnels and IPv6 GRE + FRP), picks the best working path, and fails over automatically when a carrier dies, degrades or freezes after the handshake.

Install on both servers:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/DevSorena/peyvand/main/install.sh)
peyvand-manager
```

Then run the Setup Wizard from the manager menu. Latest release: [v0.49.0](https://github.com/DevSorena/peyvand/releases/tag/v0.49.0). License: MIT.

---

<div align="center">

ساخته‌شده برای اینترنت آزاد · [کانال تلگرام](https://t.me/nullroutedev)

</div>
