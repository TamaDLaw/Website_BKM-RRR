# Threat Model Keamanan Aplikasi — Website PT. Bumi Karya Membangun

- **Sistem Target:** Website profil dan katalog PT. Bumi Karya Membangun (PT. BKM).
- **Metodologi:** STRIDE + OWASP pytm + OWASP Threat Dragon v2.
- **Cakupan Arsitektur:** Browser pengunjung dan administrator, aplikasi Apache/PHP 8.2, MySQL 8.0 (`db_bkm`), media produk di `images/`, Uptime Kuma, serta pipeline CI/CD GitHub Actions.

## 1. Data Flow Diagram (DFD) Level 0 - Level 2

```mermaid
flowchart TB
  subgraph L0_DFD["DFD Level 0: Context Diagram"]
    direction LR
    L0_Visitor[Pengunjung Publik]
    L0_Admin[Administrator]
    L0_System["0.0 Sistem Informasi Profil & Katalog PT. BKM"]
    L0_Visitor -->|Permintaan halaman dan katalog| L0_System
    L0_System -->|Halaman dan informasi publik| L0_Visitor
    L0_Admin <-->|Login, kelola konten, dan hasil perubahan| L0_System
  end

  subgraph L1_DFD["DFD Level 1: Arsitektur Utama & Trust Boundary"]
    direction TB
    L1_Visitor[Pengunjung Publik<br/>Browser eksternal]
    L1_Admin[Administrator<br/>Browser eksternal]

    subgraph L1_TrustBoundary["Trust Boundary: Jaringan internal Docker Compose"]
      direction TB
      subgraph L1_WebContainer["Container web: PHP dan Apache"]
        direction TB
        L1_Public["1.0 Layanan Halaman Publik"]
        L1_Auth["2.0 Autentikasi & Sesi<br/>(login/logout)"]
        L1_Content["3.0 Manajemen Konten Admin"]
      end

      subgraph L1_DbContainer["Container db: MySQL 8.0"]
        L1_Database[(Database db_bkm<br/>MySQL :3306<br/>admin, produk, kontak_sales)]
      end

      subgraph L1_MonitorContainer["Container monitoring"]
        L1_Monitor["4.0 Monitoring (Uptime Kuma)"]
        L1_MonitorData[(Volume uptime_kuma_data<br/>/app/data)]
      end
    end

    L1_ImageDirectory[(Direktori gambar<br/>host ./images<br/>bind mount ke /var/www/html/images)]

    L1_Visitor -->|HTTP :8080 ke web:80| L1_Public
    L1_Public -->|HTTP: halaman publik| L1_Visitor
    L1_Admin -->|HTTP :8080: login/logout| L1_Auth
    L1_Auth -->|HTTP: hasil login dan sesi| L1_Admin
    L1_Auth -->|Sesi admin valid| L1_Content
    L1_Content -->|HTTP: dashboard dan hasil CRUD| L1_Admin

    L1_Public <-->|TCP :3306; baca produk dan kontak_sales| L1_Database
    L1_Auth <-->|TCP :3306; login.php membaca admin| L1_Database
    L1_Content <-->|TCP :3306; CRUD produk dan kontak_sales| L1_Database
    L1_Public -->|Baca gambar katalog| L1_ImageDirectory
    L1_Content <-->|Unggah, ganti, atau hapus gambar| L1_ImageDirectory

    L1_Admin -->|HTTP :3001| L1_Monitor
    L1_Monitor <-->|Data konfigurasi dan status tersimpan| L1_MonitorData
  end

  subgraph L2_DFD["DFD Level 2: Detail Sub-Proses Manajemen Admin (Dekomposisi Proses 3.0)"]
    direction TB
    L2_Admin[Administrator]
    L2_LoginContext["Konteks autentikasi di luar proses 3.0<br/>login.php"]
    L2_Session[(Sesi PHP<br/>admin_id)]
    L2_AdminTable[(Tabel admin)]

    L2_Validate["3.1 Validasi Sesi Admin<br/>admin.php"]
    L2_ProductCRUD["3.2 Kelola Data Produk<br/>tambah_produk.php, edit_produk.php, hapus_produk.php"]
    L2_SalesCRUD["3.3 Kelola Kontak Sales<br/>tambah_kontak_sales.php, edit_kontak_sales.php, hapus_kontak_sales.php"]

    L2_ProductTable[(Tabel produk)]
    L2_SalesTable[(Tabel kontak_sales)]
    L2_ImageFolder[(Folder unggahan aktual<br/>__DIR__/images/ = /var/www/html/images/)]

    L2_Admin -->|Kredensial login| L2_LoginContext
    L2_LoginContext <-->|SELECT akun; username dan hash password| L2_AdminTable
    L2_LoginContext -->|Setelah password_verify berhasil: admin_id| L2_Session
    L2_Admin -->|Permintaan admin dan cookie sesi| L2_Validate
    L2_Validate <-->|Baca dan validasi admin_id| L2_Session
    L2_Validate -->|Sesi valid; tampilkan dashboard| L2_ProductCRUD
    L2_Validate -->|Sesi valid; tampilkan dashboard| L2_SalesCRUD

    L2_Validate <-->|SELECT daftar produk untuk dashboard| L2_ProductTable
    L2_Validate <-->|SELECT daftar kontak untuk dashboard| L2_SalesTable
    L2_ProductCRUD <-->|SELECT, INSERT, UPDATE, DELETE| L2_ProductTable
    L2_ProductCRUD <-->|Simpan dan hapus file gambar| L2_ImageFolder
    L2_SalesCRUD <-->|SELECT, INSERT, UPDATE, DELETE| L2_SalesTable
  end
```
![Arsitektur DFD Website PT. BKM](./dfd-arsitektur-bkm.png)

## 2. Analisis Ancaman STRIDE & Matriks Mitigasi

Dari 149 finding mentah pytm, analisis ini menyisakan ancaman yang cocok dengan alur PHP, MySQL, unggahan gambar, dan deployment Docker PT. BKM. Temuan generik untuk teknologi yang tidak dipakai (misalnya SOAP, LDAP, atau registry OS) dikeluarkan; beberapa risiko spesifik yang tidak dimodelkan pytm, seperti CSRF pada endpoint hapus dan kredensial statis, ditambahkan dari pemeriksaan kode. ID `pytm` merujuk ke finding mentah, sedangkan ID `APP-*` adalah hasil review kode. Tingkat risiko menilai dampak dan kontrol yang terlihat pada konfigurasi saat ini.

| ID & Kategori STRIDE | Ancaman & Komponen Target | Tingkat Risiko | Status Kontrol Saat Ini | Rekomendasi Mitigasi Teknis |
|---|---|---|---|---|
| `CR01` (pytm) / Spoofing | Pembajakan sesi administrator melalui HTTP pada `docker-compose.yml` port `8080:80`, `login.php`, dan sesi yang dipakai `admin.php`. | High | `login.php` memakai `session_regenerate_id(true)`; halaman admin dan endpoint produk memeriksa `$_SESSION['admin_id']`. Namun koneksi browser ke port 8080 tidak memakai TLS dan tidak ada konfigurasi cookie `Secure` yang terlihat. | Sajikan aplikasi hanya melalui HTTPS pada reverse proxy, redirect HTTP ke HTTPS, aktifkan HSTS, `session.use_strict_mode`, serta cookie `Secure`, `HttpOnly`, dan `SameSite=Lax` atau `Strict`; tetapkan batas waktu sesi. |
| `CR03` (pytm) / Spoofing | Tebakan password berulang pada `login.php` terhadap akun di tabel `admin` pada `db_bkm`. | Medium | Query login memakai prepared statement, hash diverifikasi dengan `password_verify()`, dan pesan kredensial salah dibuat umum. Tidak tampak pembatasan laju atau jeda percobaan login. | Terapkan throttling bertahap per akun dan alamat IP, pencatatan percobaan, kebijakan password kuat, serta MFA untuk administrator; hindari lockout permanen yang mudah disalahgunakan untuk DoS. |
| `APP-CSRF-01` (review kode) / Tampering | Pemalsuan permintaan untuk menghapus baris tabel `produk` dan file terkait melalui `hapus_produk.php?id=...`; form tambah/edit juga tidak mengirim token CSRF. | High | Pemeriksaan sesi admin ada, tetapi `hapus_produk.php` mengubah data melalui GET dan tidak memverifikasi token CSRF. Konfirmasi JavaScript bukan perlindungan CSRF. | Ubah operasi mutasi menjadi POST, validasi token CSRF server-side pada seluruh form mutasi, dan gunakan cookie `SameSite`; jangan melakukan penghapusan melalui tautan GET. |
| `AC06` (pytm) / Tampering | Unggahan file berbahaya melalui `tambah_produk.php` dan `edit_produk.php` ke folder `images/`, yang berada di bawah document root. | Medium | Ada allowlist JPG/JPEG/PNG, pemeriksaan ekstensi dan MIME, `getimagesize()`, batas 2 MB, serta nama file acak. Kode belum mengenkode ulang gambar dan konfigurasi Apache tidak terlihat menonaktifkan eksekusi di `images/`. | Dekode dan enkode ulang gambar ke format raster yang diizinkan, simpan upload di luar document root bila memungkinkan, atau larang handler/eksekusi skrip pada `images/`; batasi izin tulis hanya ke direktori upload. |
| `DE04` (pytm) / Repudiation | Perubahan produk dan kontak oleh admin tidak dapat ditelusuri dengan andal pada `admin.php`, endpoint CRUD, serta tabel `produk` dan `kontak_sales`. | Medium | `error_log()` dipakai untuk kegagalan tertentu, tetapi operasi CRUD yang berhasil tidak menghasilkan audit event; skema tabel tidak menyimpan aktor atau waktu perubahan. | Catat aktor (`admin_id`), aksi, entitas/ID, waktu UTC, hasil, dan correlation ID ke audit log terpisah yang append-only; batasi akses dan retensi log serta hindari mencatat kredensial. |
| `APP-AUD-01` (review kode) / Repudiation | Administrator dapat menyangkal login atau logout pada `login.php` dan `logout.php` karena siklus autentikasi tidak memiliki riwayat audit. | Medium | Login mengisi sesi dan logout menghancurkannya, tetapi tidak mencatat login berhasil/gagal atau logout; error koneksi saja yang dicatat. | Tambahkan event audit login berhasil/gagal dan logout dengan identitas akun, waktu, alamat sumber yang diperlakukan sesuai kebijakan privasi, dan hasil; kirim log ke penyimpanan terpusat dengan akses terbatas. |
| `DE01` (pytm) / Information Disclosure | Penyadapan kredensial login, cookie sesi, dan respons admin pada HTTP publik `:8080` ke Apache `:80`. | High | Compose memublikasikan HTTP tanpa terminasi TLS yang tampak; koneksi SQL `:3306` tidak dipublikasikan ke host dan berada di jaringan Compose. | Wajibkan TLS pada jalur browser, tutup akses HTTP selain redirect, dan gunakan TLS antarlayanan jika model deployment melintasi host/jaringan yang tidak dipercaya. |
| `APP-DISC-01` (review kode) / Information Disclosure | Kredensial MySQL statis ada di `docker-compose.yml` dan `koneksi.php`; `db_bkm.sql` juga berisi hash password admin serta nomor WhatsApp sales. | High | Workflow `.github/workflows/ci-security.yml` menjalankan Gitleaks, tetapi pemindaian tidak menghapus rahasia yang sudah berada di berkas/revisi repository. Compose tidak memakai Docker secrets. | Rotasi kredensial DB yang sudah tersimpan di source, pindahkan rahasia ke GitHub Actions Secrets/Docker secrets atau secret manager, dan batasi akses repository serta backup SQL; jangan mencetak rahasia pada log. |
| `DO01` (pytm) / Denial of Service | Banjir request ke situs publik dan `login.php` melalui port `8080`; dapat menghabiskan worker Apache/PHP dan koneksi MySQL. | Medium | Tidak tampak rate limit aplikasi atau batas CPU/memori/worker di `docker-compose.yml`; autentikasi memakai prepared statement tetapi itu tidak membatasi volume request. | Pasang rate limit dan connection/request timeout pada reverse proxy, batasi worker PHP/Apache dan sumber daya kontainer, serta monitor lonjakan login dan koneksi DB. |
| `DO02` (pytm) / Denial of Service | Alokasi CPU, memori, dan disk berlebih melalui request upload berulang ke `tambah_produk.php`/`edit_produk.php` dan folder `images/`. | Medium | Setiap gambar dibatasi 2 MB dan formatnya diperiksa, tetapi tidak ada kuota total folder, batas dimensi/pixel, atau resource limit kontainer yang terlihat. | Batasi dimensi gambar sebelum decode, enkode ulang, tetapkan kuota dan throttling upload, serta atur memory/CPU/PID dan ruang penyimpanan kontainer; pantau volume `images/`. |
| `APP-EOP-01` (review kode) / Elevation of Privilege | Jika proses web dikompromikan, bind mount `./:/var/www/html` pada `docker-compose.yml` memberi kontainer jalur tulis ke seluruh pohon proyek yang dipasang, bukan hanya upload. | High | Compose tidak menandai bind mount sebagai read-only dan tidak memisahkan kode aplikasi dari `images/`; dampak tulis pada host bergantung pada izin filesystem Docker. | Pasang source code read-only, pindahkan `images/` ke volume/direktori terpisah yang hanya writable untuk upload, jalankan proses sebagai non-root, dan drop capability yang tidak diperlukan. |
| `AC01` (pytm) / Elevation of Privilege | Penyalahgunaan hak DB dari aplikasi pada kontainer MySQL `db_bkm`: akun `bkm_user` digunakan oleh `koneksi.php` untuk seluruh operasi aplikasi. | Medium | Akun aplikasi dipisahkan dari `root`, tetapi inisialisasi image MySQL umumnya memberi `MYSQL_USER` hak penuh pada `MYSQL_DATABASE`; kredensial juga statis di source. | Verifikasi `SHOW GRANTS` pada runtime; gunakan akun aplikasi dengan hak minimum `SELECT/INSERT/UPDATE/DELETE` yang diperlukan dan akun terpisah untuk migrasi/DDL; rotasi rahasia. |
| `APP-EOP-02` (review CI/CD) / Elevation of Privilege | Image dengan kerentanan CRITICAL/HIGH dapat tetap dipush ke GHCR oleh job `build-and-push-docker` di `.github/workflows/ci-security.yml`. | Medium | Trivy memindai image dengan severity CRITICAL/HIGH, tetapi `exit-code: '0'` membuat temuan tidak menggagalkan job sebelum langkah push. | Ubah `exit-code` menjadi `'1'`, tetapkan kebijakan exception dengan masa berlaku dan pemilik, serta perbarui/pin image dasar dan action ke versi atau digest yang ditinjau. |

## 3. Korelasi Pemodelan Ancaman STRIDE dengan Hasil SAST & DAST

Korelasi ini menggabungkan 13 risiko prioritas Bagian 2 dengan kontrol yang dikonfigurasi di GitHub Actions dan hasil pemindaian dinamis ZAP. Laporan `dast-zap-report.html` dibuat oleh ZAP 2.17.0 pada 15 November 2026 terhadap `http://host.docker.internal:8080`; ZAP merangkum 2 alert High, 3 Medium, 10 Low, dan 4 Informational (0 false positive ditandai). Hasil ZAP adalah observasi pada target dan waktu pemindaian tersebut, bukan jaminan bahwa seluruh endpoint telah diuji.

| Area korelasi | Bukti DAST / CI aktual | Kaitan ke risiko STRIDE | Implikasi dan tindak lanjut |
|---|---|---|---|
| Transport dan sesi | ZAP menguji target HTTP. Cookie `PHPSESSID` pada `login.php` dilaporkan tanpa flag `HttpOnly` (Low) dan tanpa `SameSite` (Low). | `CR01`, `DE01`, `APP-CSRF-01` | Selaras dengan risiko penyadapan sesi dan CSRF. Terapkan HTTPS di seluruh jalur browser serta konfigurasi cookie `Secure`, `HttpOnly`, dan `SameSite`; tetap gunakan token CSRF untuk aksi mutasi. |
| Proteksi form | ZAP melaporkan `Absence of Anti-CSRF Tokens` (Medium), dua instance pada form login `login.html` dan `login.php`. Kode `hapus_produk.php` juga menerima perubahan melalui GET tanpa token. | `APP-CSRF-01` | Temuan DAST mengonfirmasi token CSRF tidak tampak pada form yang terjangkau scan, sedangkan penghapusan via GET adalah risiko tambahan yang terlihat langsung pada kode. Pindahkan mutasi ke POST dan validasi token server-side. |
| Header respons | ZAP melaporkan CSP tidak disetel dan header anti-clickjacking hilang (Medium); `X-Content-Type-Options`, COEP/COOP/CORP, Permissions Policy, serta beberapa header pembocor versi juga muncul sebagai Low. | `DE01`, `APP-EOP-02` (informasi versi/dependensi) | Tambahkan CSP yang sesuai aset situs, `frame-ancestors` atau `X-Frame-Options`, `X-Content-Type-Options: nosniff`, dan header lain sesuai kebutuhan. Minimalkan banner versi setelah memastikan versi komponen telah diperbarui. |
| Versi runtime | ZAP menandai Apache `2.4.69` dan PHP `8.2.35` sebagai versi dengan kerentanan yang diketahui (masing-masing High). Laporan mencantumkan CVE dan mengingatkan bahwa distro dapat melakukan backport; status patch perlu diverifikasi terhadap image yang benar-benar dipakai. | `APP-EOP-02`, `DO01` | Perbarui base image `php:8.2-apache` ke patch image yang didukung dan rebuild; verifikasi advisori serta patch Debian pada image. Jangan menganggap banner versi saja sebagai bukti eksploitabilitas. |
| Pemindaian CI | `.github/workflows/ci-security.yml` menjalankan Gitleaks, PHP syntax lint, Semgrep untuk PHP/OWASP Top 10, dan Trivy untuk image dengan severity CRITICAL/HIGH. Trivy memakai `exit-code: '0'`; perintah Semgrep tidak menyertakan `--error`. | `APP-DISC-01`, `APP-EOP-02`, dan risiko kualitas implementasi kode | Pipeline sudah menjalankan scanner, tetapi konfigurasi yang terlihat belum membuat hasil Trivy atau Semgrep menjadi gate yang tegas. Ganti Trivy ke exit non-zero sesuai kebijakan dan tetapkan perilaku gagal Semgrep, lalu simpan hasil SARIF/artefak agar dapat ditinjau. Tidak ada keluaran eksekusi Trivy/Semgrep di artefak proyek ini, jadi status temuan aktual CI belum dapat disimpulkan. |
| Cakupan pemindaian | Ringkasan ZAP menunjukkan endpoint login, halaman publik, dan resource statis, tetapi bukti yang ditampilkan tidak membuktikan setiap alur admin terautentikasi atau operasi CRUD telah dipindai. | `APP-CSRF-01`, `AC06`, `DE04`, `DO02` | Jalankan DAST terautentikasi pada staging untuk form admin dan endpoint mutasi, termasuk unggah gambar; lindungi data produksi dan batasi dampak aksi destruktif saat pemindaian. |

## 4. Peta Jalan Prioritas Mitigasi (Remediation Roadmap)

### Fase 1 — Prioritas Kritis/Tinggi (Perbaikan Kode & Transport)

- **Transport dan cookie:** Pasang HTTPS pada reverse proxy, redirect HTTP, aktifkan HSTS setelah HTTPS stabil, dan set cookie sesi `Secure`, `HttpOnly`, serta `SameSite`; tindak lanjut `CR01`/`DE01` dan temuan cookie ZAP.
- **CSRF dan metode mutasi:** Tambahkan token CSRF di seluruh form autentikasi dan administrasi, ubah penghapusan di `hapus_produk.php` serta endpoint mutasi lain menjadi POST, dan validasi token server-side (`APP-CSRF-01`).
- **Rahasia dan runtime rentan:** Rotasi password MySQL yang sudah tersimpan di `koneksi.php`/`docker-compose.yml`, pindahkan ke environment/secrets yang dikelola, dan verifikasi lalu perbarui patch image Apache/PHP yang ditandai ZAP (`APP-DISC-01`, alert versi High).

### Fase 2 — Prioritas Menengah (Hardening Kontainer & Aplikasi)

- **Isolasi berkas:** Ubah bind mount source menjadi read-only dan pisahkan `images/` ke mount khusus writable; nonaktifkan eksekusi skrip dari direktori media, enkode ulang gambar, serta terapkan kuota dan batas dimensi (`APP-EOP-01`, `AC06`, `DO02`).
- **Abuse kontrol login dan request:** Terapkan rate limiting login dan endpoint mahal, timeout serta limit CPU/memori/worker container (`CR03`, `DO01`, `DO02`).
- **Audit admin:** Catat login berhasil/gagal, logout, dan operasi CRUD dengan actor ID, waktu, target, dan hasil; lindungi log dari perubahan (`DE04`, `APP-AUD-01`).
- **Least privilege database:** Periksa `SHOW GRANTS`, batasi akun runtime aplikasi, dan pisahkan akun migrasi/DDL (`AC01`).
- **Header browser:** Terapkan CSP, anti-clickjacking, `X-Content-Type-Options`, dan header kebijakan lintas-origin yang sesuai dengan kebutuhan halaman berdasarkan alert ZAP.

### Fase 3 — Penguatan CI/CD & Operasional

- **Gate scanner:** Ubah `exit-code` Trivy dari `'0'` menjadi kebijakan gagal yang sesuai, jalankan Semgrep dengan `--error`, tinjau temuan dan exception secara terukur, serta arsipkan SARIF/hasil scan (`APP-EOP-02`).
- **Pemeliharaan supply chain:** Pin GitHub Actions dan base image ke versi/digest yang ditinjau, rebuild rutin, dan verifikasi patch terhadap temuan versi Apache/PHP dari ZAP.
- **Monitoring aktif:** Konfigurasikan target Uptime Kuma untuk endpoint health/readiness web dan tetapkan pemeriksaan MySQL melalui health check layanan yang sesuai; aktifkan notifikasi, uji alert, dan dokumentasikan pemilik respons insiden.
- **Validasi berkala:** Jalankan ulang DAST terautentikasi setelah fase 1–2, bandingkan hasil terhadap laporan bertanggal 15 November 2026, dan tutup temuan hanya dengan bukti verifikasi.

## 5. Daftar Artefak Pemodelan Ancaman

| Artefak | Fungsi |
|---|---|
| `THREAT_MODEL.md` | Dokumen utama: DFD tiga level, matriks ancaman STRIDE, korelasi SAST/DAST, dan rencana remediasi. |
| `dfd-arsitektur-bkm.png` | Render statis diagram DFD untuk platform yang tidak menampilkan Mermaid. |
| `threat_model.py` | Model pytm yang mendefinisikan komponen, batas kepercayaan, data flow, dan menghasilkan finding otomatis. |
| `pytm-threats-output.md` | Keluaran mentah pytm berisi daftar finding yang menjadi masukan proses kurasi. |
| `threat-model-bkm.json` | Model OWASP Threat Dragon v2.2.0 yang dapat dibuka dan ditinjau sebagai diagram STRIDE interaktif. |
