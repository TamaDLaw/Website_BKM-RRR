<?php
include 'koneksi.php';
$result_produk = mysqli_query($conn, "SELECT * FROM produk");
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Daftar produk PT. Bumi Karya Membangun.">
    <title>Produk | PT. Bumi Karya Membangun</title>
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
        <section class="content-section products-section" aria-labelledby="products-title">
            <div class="section-shell section-layout">
                <p class="section-index">02 / PRODUK</p>
                <div class="section-content">
                    <h2 id="products-title">Produk <span>kami</span></h2>
                    <div class="table-wrap">
                        <table>
                            <caption class="visually-hidden">Daftar produk BKM</caption>
                            <thead>
                                <tr>
                                    <th scope="col">Kategori</th>
                                    <th scope="col">Merek / Produk</th>
                                    <th scope="col">Gambar</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php while ($row = mysqli_fetch_assoc($result_produk)): ?>
                                    <tr>
                                        <td><?= htmlspecialchars($row['kategori'], ENT_QUOTES, 'UTF-8') ?></td>
                                        <td><?= htmlspecialchars($row['nama_produk'], ENT_QUOTES, 'UTF-8') ?></td>
                                        <td>
                                            <div class="product-images">
                                                <img class="product-image" src="images/<?= htmlspecialchars($row['gambar'], ENT_QUOTES, 'UTF-8') ?>" alt="<?= htmlspecialchars($row['nama_produk'], ENT_QUOTES, 'UTF-8') ?>">
                                            </div>
                                        </td>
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