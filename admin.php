<?php
session_start();

if (empty($_SESSION['admin_id'])) {
    header('Location: login.html');
    exit;
}

require_once __DIR__ . '/koneksi.php';

try {
    $result = mysqli_query($conn, 'SELECT * FROM produk');
} catch (mysqli_sql_exception $exception) {
    error_log('Product query failed: ' . $exception->getMessage());
    $result = false;
}

try {
    $salesResult = mysqli_query($conn, 'SELECT * FROM kontak_sales');
} catch (mysqli_sql_exception $exception) {
    error_log('Sales query failed: ' . $exception->getMessage());
    $salesResult = false;
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Dashboard admin PT. Bumi Karya Membangun.">
    <title>Dashboard Admin | PT. Bumi Karya Membangun</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="admin-page">
    <header class="admin-header">
        <div class="admin-header-inner">
            <a class="admin-brand" href="index.html" aria-label="PT. Bumi Karya Membangun, Beranda">
                <img src="images/logo-bkm.jpg" alt="Logo PT. Bumi Karya Membangun" class="admin-logo">
                <span>Dashboard Admin PT. BKM</span>
            </a>
            <a class="button button-logout" href="logout.php">Logout</a>
        </div>
    </header>

    <main class="admin-main">
        <div class="admin-shell">
            <div class="admin-page-heading">
                <div>
                    <p class="admin-eyebrow">RUANG KENDALI</p>
                    <h1>Kelola Data</h1>
                </div>
                <p class="admin-welcome">Selamat datang, <?= htmlspecialchars($_SESSION['admin_username'] ?? 'Admin', ENT_QUOTES, 'UTF-8') ?></p>
            </div>

            <div class="admin-panels">
                <section class="admin-panel" aria-labelledby="products-heading">
                    <div class="admin-panel-heading">
                        <div>
                            <p class="admin-eyebrow">KATALOG</p>
                            <h2 id="products-heading">Kelola Produk</h2>
                        </div>
                        <a class="button button-primary" href="tambah_produk.php">+ Tambah Data</a>
                    </div>
                    <div class="admin-table-wrap">
                        <table class="admin-table">
                            <thead>
                                <tr>
                                    <th scope="col">Kategori</th>
                                    <th scope="col">Merek / Produk</th>
                                    <th scope="col">Gambar</th>
                                    <th scope="col">Aksi</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php
                                if ($result) {
                                    while ($row = mysqli_fetch_assoc($result)) {
                                        echo '<tr>';
                                        echo '<td>' . htmlspecialchars($row['kategori'], ENT_QUOTES, 'UTF-8') . '</td>';
                                        echo '<td>' . htmlspecialchars($row['nama_produk'], ENT_QUOTES, 'UTF-8') . '</td>';
                                        echo '<td>' . htmlspecialchars($row['gambar'], ENT_QUOTES, 'UTF-8') . '</td>';
                                        echo '<td class="admin-actions"><a class="button button-small" href="edit_produk.php?id=' . (int) $row['id'] . '">Edit</a> <a class="button button-small button-danger" href="hapus_produk.php?id=' . (int) $row['id'] . '" onclick="return confirm(\'Apakah Anda yakin ingin menghapus data produk dan gambarnya ini?\');">Hapus</a></td>';
                                        echo '</tr>';
                                    }
                                } else {
                                    echo '<tr><td colspan="4">Data produk tidak dapat dimuat.</td></tr>';
                                }
                                ?>
                            </tbody>
                        </table>
                    </div>
                </section>

                <section class="admin-panel" aria-labelledby="sales-heading">
                    <div class="admin-panel-heading">
                        <div>
                            <p class="admin-eyebrow">TIM LAPANGAN</p>
                            <h2 id="sales-heading">Kelola Kontak Sales</h2>
                        </div>
                        <a class="button button-primary" href="tambah_kontak_sales.php">+ Tambah Data</a>
                    </div>
                    <div class="admin-table-wrap">
                        <table class="admin-table">
                            <thead>
                                <tr>
                                    <th scope="col">Wilayah</th>
                                    <th scope="col">Nama Sales</th>
                                    <th scope="col">WhatsApp</th>
                                    <th scope="col">Aksi</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php if ($salesResult): ?>
                                    <?php while ($row = mysqli_fetch_assoc($salesResult)): ?>
                                        <tr>
                                            <td><?= htmlspecialchars($row['wilayah'], ENT_QUOTES, 'UTF-8') ?></td>
                                            <td><?= htmlspecialchars($row['nama_sales'], ENT_QUOTES, 'UTF-8') ?></td>
                                            <td><?= htmlspecialchars($row['whatsapp'], ENT_QUOTES, 'UTF-8') ?></td>
                                            <td class="admin-actions">
                                                <a class="button button-small" href="edit_kontak_sales.php?id=<?= (int) $row['id'] ?>">Edit</a>
                                                <a class="button button-small button-danger" href="hapus_kontak_sales.php?id=<?= (int) $row['id'] ?>" onclick="return confirm('Apakah Anda yakin ingin menghapus data kontak sales ini?');">Hapus</a>
                                            </td>
                                        </tr>
                                    <?php endwhile; ?>
                                <?php else: ?>
                                    <tr>
                                        <td colspan="4">Data kontak sales tidak dapat dimuat.</td>
                                    </tr>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </section>
            </div>
        </div>
    </main>
</body>
</html>