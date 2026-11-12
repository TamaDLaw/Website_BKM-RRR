<?php
session_start();

if (empty($_SESSION['admin_id'])) {
    header('Location: login.php');
    exit;
}

require_once __DIR__ . '/koneksi.php';

$error = '';
$maxFileSize = 2 * 1024 * 1024;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $kategori = isset($_POST['kategori']) && is_string($_POST['kategori']) ? trim($_POST['kategori']) : '';
    $namaProduk = isset($_POST['nama_produk']) && is_string($_POST['nama_produk']) ? trim($_POST['nama_produk']) : '';
    $file = $_FILES['gambar'] ?? null;

    if ($kategori === '' || strlen($kategori) > 100 || $namaProduk === '' || strlen($namaProduk) > 150) {
        $error = 'Kategori dan nama produk wajib diisi dengan panjang yang valid.';
    } elseif (!is_array($file) || !isset($file['error'], $file['size'], $file['tmp_name'], $file['name']) || $file['error'] !== UPLOAD_ERR_OK) {
        $error = 'Pilih file gambar yang valid untuk diunggah.';
    } elseif ($file['size'] <= 0 || $file['size'] > $maxFileSize) {
        $error = 'Ukuran gambar maksimal 2 MB.';
    } else {
        $extension = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
        $allowedTypes = [
            'jpg' => 'image/jpeg',
            'jpeg' => 'image/jpeg',
            'png' => 'image/png',
        ];

        $fileInfo = new finfo(FILEINFO_MIME_TYPE);
        $mimeType = $fileInfo->file($file['tmp_name']);
        $imageInfo = @getimagesize($file['tmp_name']);
        $isAllowedImage = isset($allowedTypes[$extension])
            && $mimeType === $allowedTypes[$extension]
            && $imageInfo !== false
            && $imageInfo['mime'] === $allowedTypes[$extension];

        if (!$isAllowedImage) {
            $error = 'Format gambar harus JPG, JPEG, atau PNG yang valid.';
        } else {
            try {
                $fileName = bin2hex(random_bytes(16)) . '.' . $extension;
                $imagePath = __DIR__ . '/images/' . $fileName;

                if (!move_uploaded_file($file['tmp_name'], $imagePath)) {
                    $error = 'Gambar gagal diunggah. Silakan coba kembali.';
                } else {
                    try {
                        $statement = $conn->prepare('INSERT INTO produk (kategori, nama_produk, gambar) VALUES (?, ?, ?)');
                        $statement->bind_param('sss', $kategori, $namaProduk, $fileName);
                        $statement->execute();
                        $statement->close();

                        header('Location: admin.php');
                        exit;
                    } catch (mysqli_sql_exception $exception) {
                        if (is_file($imagePath)) {
                            unlink($imagePath);
                        }

                        error_log('Product insert failed: ' . $exception->getMessage());
                        $error = 'Data produk gagal disimpan. Silakan coba kembali.';
                    }
                }
            } catch (Throwable $exception) {
                error_log('Product upload failed: ' . $exception->getMessage());
                $error = 'Gambar gagal diproses. Silakan coba kembali.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Tambah produk PT. Bumi Karya Membangun.">
    <title>Tambah Produk | PT. Bumi Karya Membangun</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="login-page">
    <main class="login-card">
        <a class="login-home" href="admin.php" aria-label="Kembali ke dashboard admin">
            <img class="login-logo" src="images/logo-bkm.jpg" alt="Logo PT. Bumi Karya Membangun">
        </a>
        <p class="login-eyebrow">RUANG KENDALI</p>
        <h1 class="login-title">Tambah Produk</h1>

        <?php if ($error !== ''): ?>
            <p class="login-error" role="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
        <?php endif; ?>

        <form class="login-form" action="tambah_produk.php" method="post" enctype="multipart/form-data">
            <p class="form-field">
                <label for="kategori">Kategori</label>
                <input id="kategori" name="kategori" type="text" maxlength="100" required>
            </p>
            <p class="form-field">
                <label for="nama_produk">Nama Produk</label>
                <input id="nama_produk" name="nama_produk" type="text" maxlength="150" required>
            </p>
            <p class="form-field">
                <label for="gambar">Gambar (JPG, JPEG, PNG; maksimal 2 MB)</label>
                <input id="gambar" name="gambar" type="file" accept=".jpg,.jpeg,.png,image/jpeg,image/png" required>
            </p>
            <button class="button button-primary login-submit" type="submit">Simpan</button>
        </form>
        <a class="login-back" href="admin.php">Kembali ke Dashboard</a>
    </main>
</body>
</html>
