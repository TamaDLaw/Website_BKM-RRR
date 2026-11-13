<?php
include 'koneksi.php';
$result_sales = mysqli_query($conn, "SELECT * FROM kontak_sales");
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Hubungi PT. Bumi Karya Membangun.">
    <title>Kontak | PT. Bumi Karya Membangun</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <header class="site-header">
        <a class="wordmark" href="index.html" aria-label="PT. Bumi Karya Membangun, Beranda">
            <img src="images/logo-bkm.jpg" alt="Logo PT BKM" class="site-logo">
        </a>
        <nav class="site-nav" aria-label="Navigasi utama">
            <a href="index.html">Beranda</a>
            <a href="tentang.html">Tentang</a>
            <a href="produk.php">Produk</a>
            <a href="lokasi.html">Lokasi</a>
            <a class="nav-contact" href="kontak.php">Kontak Sales <span aria-hidden="true">↗</span></a>
        </nav>
    </header>

    <main>
        <section class="contact-section" aria-labelledby="contact-title">
            <div class="section-shell">
                <div class="contact-layout">
                    <p class="section-index">04 / HUBUNGI KAMI</p>
                    <h2 id="contact-title">Mari mulai <span>percakapan.</span></h2>
                    <a class="contact-link" href="mailto:bumikaryam@gmail.com">Hubungi tim BKM <span aria-hidden="true">↗</span></a>
                </div>
                <div class="contact-info">
                    <p><strong>Alamat</strong>Perumahan Grand Depok City Sector Ruko Verbena No 9, Tirtajaya, Sukmajaya, Kota Depok, Jawa Barat 16412.</p>
                    <p><strong>Telepon</strong><a href="tel:+622177975324">021-7797 5324</a></p>
                    <p><strong>Email</strong><a href="mailto:bumikaryam@gmail.com">bumikaryam@gmail.com</a></p>
                </div>
                <div class="contact-sales">
                    <h3>Lokasi &amp; Rute Sales</h3>
                    <div class="table-wrap">
                        <table>
                            <caption class="visually-hidden">Wilayah dan kontak WhatsApp sales BKM</caption>
                            <thead>
                                <tr>
                                    <th scope="col">Wilayah</th>
                                    <th scope="col">Nama Sales</th>
                                    <th scope="col">WhatsApp</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php while ($row = mysqli_fetch_assoc($result_sales)): ?>
                                    <?php $whatsapp = htmlspecialchars($row['whatsapp'], ENT_QUOTES, 'UTF-8'); ?>
                                    <tr>
                                        <td><?= htmlspecialchars($row['wilayah'], ENT_QUOTES, 'UTF-8') ?></td>
                                        <td><?= htmlspecialchars($row['nama_sales'], ENT_QUOTES, 'UTF-8') ?></td>
                                        <td><a class="sales-whatsapp" href="https://wa.me/<?= $whatsapp ?>" target="_blank" rel="noopener noreferrer"><?= $whatsapp ?></a></td>
                                    </tr>
                                <?php endwhile; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </section>
    </main>
    <footer class="site-footer">
        <div class="section-shell footer-inner">
            <span>&copy; 2026 PT. Bumi Karya Membangun. Hak cipta dilindungi.</span>
            <a class="portal-link" href="login.html">Portal Karyawan</a>
        </div>
    </footer>
</body>
</html>