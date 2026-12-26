# سراب (SARAB) و بادصبا (BADSABA) — مشخصات پروتکل‌ها (v0.41.0)

> **وضعیت صادقانه:** این دو پروتکل در محیطی بدون کامپایلر Rust نوشته شدند. الگوریتم‌ها با بازپیاده‌سازی مستقل
> در Python راستی‌آزمایی شدند (`scripts/check_logic_ports_v41.py`)، ولی کد Rust هنوز کامپایل و تست **نشده**.
> قبل از هر استقرار: `cargo test --locked --lib` و `cargo build --release --features full`.

## ۱) SARAB — `sarab://UP_HOST:PORT[+DOWN_HOST:PORT]` · `--sarab-listen`

قبل از این نسخه SARAB فقط چند «قطعهٔ ساختمانی» بود (`EpochKeyRing`، `PolyFrame`، `ChaffPacer`) که فقط در
`pair_test` استفاده می‌شد؛ در `transport_engine` و `autopilot` به‌عنوان کریر قابل‌انتخاب معرفی شده بود ولی
هیچ‌چیزی نمی‌توانست `sarab://` را dial کند. حالا یک کریر کامل دارد. سه ویژگی که با بقیهٔ کریرهای UDP فرق دارد:

1. **چرخش پوشش در هر بسته.** هر بسته به‌نوبت `QuicShort → StunLike → Dtls13AppData` می‌شود (SHABNAM/ZALZAL
   یک شکل را برای کل نشست ثابت نگه می‌دارند). گیرنده هر سه شکل را روی پنجرهٔ ±۱ epoch امتحان می‌کند
   (حداکثر ۹ تلاش، ارزان چون فیلتر ساختاری CID قبل از HMAC اجرا می‌شود).
2. **کلید مشترک به‌ازای (جهت، epoch).** `session_id` فقط داخل متن رمزشدهٔ احرازشده است؛ جهت‌های
   `DIR_UPLINK=1`، `DIR_DOWNLINK=2`، `DIR_PILOT_DOWN=3` کلیدهای کاملاً مستقل دارند.
3. **شکافتن واقعی مسیر + chaff.** اگر URI شامل `+DOWN_HOST:PORT` باشد کلاینت سوکت دوم می‌گشاید و روی آن بستهٔ
   «pilot» می‌فرستد؛ Exit مسیر downlink را از *آدرس مبدأ pilot* یاد می‌گیرد (هیچ آدرسی داخل payload نیست) و
   داده‌های S2C را به آن می‌فرستد ⇒ دو 5-tuple متفاوت برای C2S و S2C. `ChaffPacer` در سکوت، دیتاگرام‌های
   تصادفی‌اندازهٔ بودجه‌دار می‌فرستد.

**قالب بستهٔ داخلی:** `session_id(8) flags(1) seq(4) ack(4) sack(4) len(2) payload(≤1024)`؛ سپس
`nonce(8) | XOR-keystream(HMAC-SHA256) | tag(16)` و در نهایت `PolyFrame`.
**سخت‌سازی نسبت به SHABNAM:** کلاینت همیشه به آدرس ثابت URI می‌فرستد (به مبدأ پاسخ‌ها اعتماد نمی‌کند).
`DATA` همیشه ACK می‌شود (حتی تکراری).

## ۲) BADSABA — `badsaba://TARGET:PORT/ZONE` · `--badsaba-listen … --badsaba-zone …`

**هدف:** آخرین راه‌حل وقتی «اینترنت ملی/لیست سفید» همه‌چیز را می‌بندد ولی *تفکیک نام (DNS)* باز است.
بستهٔ احرازشده و رمزشده داخل queryهای TXT و پاسخ TXT پنهان می‌شود.

- **مستقیم:** `badsaba://EXIT_IP:53/t.example.com` — وقتی UDP/53 به IP خارجی عبور کند.
- **بازگشتی (recursive):** `badsaba://RESOLVER_IP:53/t.example.com` با واگذاری NS زون `t.example.com` به Exit؛
  سانسورچی فقط یک lookup به resolver مجاز می‌بیند.

**سیم:**
`query = DNS(TXT, name = base32(P_up) در لیبل‌های ≤۴۸ + zone, EDNS0)` ·
`answer = DNS(TXT, base64url(P_down))`.
`P_up = nonce(8) | XOR(sid(4) flags(1) useq(2) dack(2) payload) | tag(8)`؛
`P_down = nonce(8) | XOR(flags(1) uack(2) dseq(2) payload) | tag(8)`.

**نکات طراحی:** base32 *بی‌توجه به حروف بزرگ/کوچک* (برای 0x20-randomization)، هر query nonce تازه دارد
(cache رزولور نمی‌تواند جواب بدهد)، queryهای نامعتبر/خارج از زون ⇒ `NXDOMAIN` (Exit شبیه authoritative
با زون خالی است)، شماره‌های ۱۶بیتی با `widen_seq` بازسازی می‌شوند، پنجرهٔ AIMD، query «parked» (long-poll تا ۶۰۰ms)
برای تأخیر کم downlink، سرور در برابر query تکراری مقاوم است.

**ظرفیت (زون `t.example.com`):** ≈۱۴۶ بایت خام در query (≈۱۲۰ بایت payload)، تا ۵۴۰ بایت در پاسخ.
**محدودیت:** پهنای باند کم (ده‌ها KB/s مستقیم، کمتر از طریق resolver) و downlink مبتنی بر poll؛ برای
پیام‌رسانی/بازکلیدزنی کریرهای دیگر مناسب است نه استریم سنگین. در رتبه‌بندی خودکار آخرین گزینه است.

**فعال‌سازی در `auto://`:** `PEYVAND_BADSABA_ZONE=t.example.com` (و اختیاری `PEYVAND_BADSABA_TARGET=ip:53`).

## ادعاهای نوآوری — دقیق

DNS-tunnel به‌طور کلی ایدهٔ جدیدی نیست (iodine، dnstt و …)؛ آنچه اینجا جدید است قالب سیم اختصاصی، رمزنگاری
کلید-epoch، یکپارچگی با Autopilot/Regime-FSM و رفتار NXDOMAIN است. «هیچ‌جا وجود ندارد» را نمی‌توانم ادعا کنم؛
چیزی که می‌گویم: این قالب‌ها در این پروژه طراحی و پیاده‌سازی شده‌اند، نه کپی از ابزار دیگر.
