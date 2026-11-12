<?php
session_start();

if (empty($_SESSION['admin_id'])) {
    header('Location: login.php');
    exit;
}

require_once __DIR__ . '/koneksi.php';

$isPost = $_SERVER['REQUEST_METHOD'] === 'POST';
$id = $isPost
    ? filter_input(INPUT_POST, 'id', FILTER_VALIDATE_INT)
    : filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);

if ($id === false || $id === null || $id < 1) {
    header('Location: admin.php');
    exit;
}

try {
    $selectStatement = $conn->prepare('SELECT id, kategori, nama_produk, gambar FROM produk WHERE id = ?');
    $selectStatement->bind_param('i', $id);
    $selectStatement->execute();
    $selectStatement->bind_result($productId, $dbKategori, $dbNamaProduk, $dbGambar);
    $productFound = $selectStatement->fetch();
    $selectStatement->close();
} catch (mysqli_sql_exception $exception) {
    error_log('Product lookup failed: ' . $exception->getMessage());
    header('Location: admin.php');
    exit;
}

if (!$productFound) {
    header('Location: admin.php');
    exit;
}

$error = '';
$kategori = $dbKategori;
$namaProduk = $dbNamaProduk;
$maxFileSize = 2 * 1024 * 1024;

if ($isPost) {
    $kategori = isset($_POST['kategori']) && is_string($_POST['kategori']) ? trim($_POST['kategori']) : '';
    $namaProduk = isset($_POST['nama_produk']) && is_string($_POST['nama_produk']) ? trim($_POST['nama_produk']) : '';
    $file = $_FILES['gambar'] ?? null;
    $uploadError = is_array($file) && isset($file['error']) && is_int($file['error'])
        ? $file['error']
        : UPLOAD_ERR_NO_FILE;

    if ($kategori === '' || strlen($kategori) > 100 || $namaProduk === '' || strlen($namaProduk) > 150) {
        $error = 'Kategori dan nama produk wajib diisi dengan panjang yang valid.';
    } elseif ($uploadError === UPLOAD_ERR_NO_FILE) {
        try {
            $updateStatement = $conn->prepare('UPDATE produk SET kategori = ?, nama_produk = ? WHERE id = ?');
            $updateStatement->bind_param('ssi', $kategori, $namaProduk, $id);
            $updateStatement->execute();
            $updateStatement->close();

            header('Location: admin.php');
            exit;
        } catch (mysqli_sql_exception $exception) {
            error_log('Product update failed: ' . $exception->getMessage());
            $error = 'Data produk gagal diperbarui. Silakan coba kembali.';
        }
    } elseif ($uploadError !== UPLOAD_ERR_OK || !is_array($file)
        || !isset($file['size'], $file['tmp_name'], $file['name'])
        || !is_int($file['size']) || $file['size'] <= 0 || $file['size'] > $maxFileSize) {
        $error = 'Gambar tidak valid atau ukurannya melebihi 2 MB.';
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
                $newFileName = bin2hex(random_bytes(16)) . '.' . $extension;
                $newImagePath = __DIR__ . '/images/' . $newFileName;

                if (!move_uploaded_file($file['tmp_name'], $newImagePath)) {
                    $error = 'Gambar gagal diunggah. Silakan coba kembali.';
                } else {
                    try {
                        $updateStatement = $conn->prepare('UPDATE produk SET kategori = ?, nama_produk = ?, gambar = ? WHERE id = ?');
                        $updateStatement->bind_param('sssi', $kategori, $namaProduk, $newFileName, $id);
                        $updateStatement->execute();
                        $updateStatement->close();

                        $oldFileName = basename($dbGambar);
                        if ($oldFileName !== '' && $oldFileName !== '.' && $oldFileName !== '..') {
                            $oldImagePath = __DIR__ . '/images/' . $oldFileName;
                            if (is_file($oldImagePath) && !unlink($oldImagePath)) {
                                error_log('Unable to remove old product image: ' . $oldFileName);
                            }
                        }

                        header('Location: admin.php');
                        exit;
                    } catch (mysqli_sql_exception $exception) {
                        if (is_file($newImagePath)) {
                            unlink($newImagePath);
                        }

                        error_log('Product update failed: ' . $exception->getMessage());
                        $error = 'Data produk gagal diperbarui. Silakan coba kembali.';
                    }
                }
            } catch (Throwable $exception) {
                error_log('Product image processing failed: ' . $exception->getMessage());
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
    <meta name="description" content="Edit produk PT. Bumi Karya Membangun.">
    <title>Edit Produk | PT. Bumi Karya Membangun</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="login-page">
    <main class="login-card">
        <a class="login-home" href="admin.php" aria-label="Kembali ke dashboard admin">
            <img class="login-logo" src="images/logo-bkm.jpg" alt="Logo PT. Bumi Karya Membangun">
        </a>
        <p class="login-eyebrow">RUANG KENDALI</p>
        <h1 class="login-title">Edit Produk</h1>

        <?php if ($error !== ''): ?>
            <p class="login-error" role="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
        <?php endif; ?>

        <form class="login-form" action="edit_produk.php" method="post" enctype="multipart/form-data">
            <input type="hidden" name="id" value="<?= (int) $productId ?>">
            <input type="hidden" name="gambar_lama" value="<?= htmlspecialchars($dbGambar, ENT_QUOTES, 'UTF-8') ?>">
            <p class="form-field">
                <label for="kategori">Kategori</label>
                <input id="kategori" name="kategori" type="text" maxlength="100" value="<?= htmlspecialchars($kategori, ENT_QUOTES, 'UTF-8') ?>" required>
            </p>
            <p class="form-field">
                <label for="nama_produk">Merek / Nama Produk</label>
                <input id="nama_produk" name="nama_produk" type="text" maxlength="150" value="<?= htmlspecialchars($namaProduk, ENT_QUOTES, 'UTF-8') ?>" required>
            </p>
            <p class="form-field">
                <label for="gambar">Gambar baru (JPG, JPEG, PNG; maksimal 2 MB, opsional)</label>
                <input id="gambar" name="gambar" type="file" accept=".jpg,.jpeg,.png,image/jpeg,image/png">
            </p>
            <button class="button button-primary login-submit" type="submit">Simpan Perubahan</button>
        </form>
        <a class="login-back" href="admin.php">Kembali ke Dashboard</a>
    </main>
</body>
</html>
