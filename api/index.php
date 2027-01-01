
<?php

header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: https://rahmadmayadi14.github.io');
header('Access-Control-Allow-Headers: Content-Type, Authorization');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

/* =====================================
   FORMAT RESPONS
===================================== */

function hasil(array $data, int $kode = 200): void
{
    http_response_code($kode);
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

/* =====================================
   MEMBACA INPUT
===================================== */

function input(): array
{
    $raw = file_get_contents('php://input');
    $data = json_decode($raw, true);

    return is_array($data) ? $data : $_POST;
}

/* =====================================
   KONEKSI DATABASE MYSQL
===================================== */

function koneksi(): PDO
{
    static $pdo = null;

    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $host = getenv('DB_HOST') ?: '';
    $nama = getenv('DB_NAME') ?: '';
    $user = getenv('DB_USER') ?: '';
    $pass = getenv('DB_PASS') ?: '';

    if ($host === '' || $nama === '' || $user === '') {
        hasil([
            'success' => false,
            'message' => 'Konfigurasi database belum lengkap. Periksa DB_HOST, DB_NAME, dan DB_USER.'
        ], 500);
    }

    try {
        $pdo = new PDO(
            "mysql:host={$host};dbname={$nama};charset=utf8mb4",
            $user,
            $pass,
            [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false
            ]
        );

        return $pdo;

    } catch (Throwable $e) {
        error_log('Koneksi database gagal: ' . $e->getMessage());

        hasil([
            'success' => false,
            'message' => 'Koneksi MySQL gagal: ' . $e->getMessage()
        ], 500);
    }
}

/* =====================================
   MEMBUAT TOKEN LOGIN
===================================== */

function buatToken(int $guruId): string
{
    $secret = getenv('APP_SECRET') ?: '';

    if (strlen($secret) < 24) {
        hasil([
            'success' => false,
            'message' => 'APP_SECRET belum diatur atau terlalu pendek.'
        ], 500);
    }

    $payload = base64_encode(json_encode([
        'id' => $guruId,
        'exp' => time() + 604800
    ]));

    $signature = hash_hmac('sha256', $payload, $secret);

    return $payload . '.' . $signature;
}

/* =====================================
   MEMERIKSA LOGIN GURU
===================================== */

function guruLogin(): int
{
    $secret = getenv('APP_SECRET') ?: '';

    if (strlen($secret) < 24) {
        hasil([
            'success' => false,
            'message' => 'APP_SECRET belum diatur.'
        ], 500);
    }

    $header = $_SERVER['HTTP_AUTHORIZATION'] ?? '';

    if (!$header && function_exists('getallheaders')) {
        $headers = getallheaders();
        $header = $headers['Authorization'] ?? $headers['authorization'] ?? '';
    }

    if (!preg_match('/Bearer\s+(.+)/i', $header, $match)) {
        hasil([
            'success' => false,
            'message' => 'Silakan login kembali.'
        ], 401);
    }

    $bagian = explode('.', trim($match[1]), 2);

    if (count($bagian) !== 2) {
        hasil([
            'success' => false,
            'message' => 'Token tidak valid.'
        ], 401);
    }

    $signature = hash_hmac('sha256', $bagian[0], $secret);

    if (!hash_equals($signature, $bagian[1])) {
        hasil([
            'success' => false,
            'message' => 'Token tidak valid.'
        ], 401);
    }

    $decoded = base64_decode($bagian[0], true);
    $data = $decoded !== false ? json_decode($decoded, true) : null;

    if (
        !is_array($data) ||
        !isset($data['id']) ||
        ($data['exp'] ?? 0) < time()
    ) {
        hasil([
            'success' => false,
            'message' => 'Sesi login berakhir. Silakan login kembali.'
        ], 401);
    }

    return (int) $data['id'];
}

/* =====================================
   ROUTER API
===================================== */

$aksi = $_GET['action'] ?? '';

try {

    $pdo = koneksi();

    /* =================================
       CEK API DAN DATABASE
    ================================= */

    if ($aksi === 'health') {
        hasil([
            'success' => true,
            'message' => 'API dan MySQL berhasil terhubung.'
        ]);
    }

    /* =================================
       LOGIN GURU
    ================================= */

    if ($aksi === 'login' && $_SERVER['REQUEST_METHOD'] === 'POST') {

        $data = input();

        $username = trim((string) ($data['username'] ?? ''));
        $password = (string) ($data['password'] ?? '');

        if ($username === '' || $password === '') {
            hasil([
                'success' => false,
                'message' => 'Username dan password wajib diisi.'
            ], 422);
        }

        $q = $pdo->prepare("
            SELECT `id`, `Nama`, `Username`, `Password`
            FROM `guru`
            WHERE `Username` = ?
            LIMIT 1
        ");

        $q->execute([$username]);
        $guru = $q->fetch();

        if (!$guru) {
            hasil([
                'success' => false,
                'message' => 'Username atau password salah.'
            ], 401);
        }

        $passwordDatabase = (string) $guru['Password'];

        $valid = password_verify($password, $passwordDatabase)
            || hash_equals($passwordDatabase, $password);

        if (!$valid) {
            hasil([
                'success' => false,
                'message' => 'Username atau password salah.'
            ], 401);
        }

        // Ubah password teks biasa menjadi hash.
        if (!password_verify($password, $passwordDatabase)) {

            $update = $pdo->prepare("
                UPDATE `guru`
                SET `Password` = ?
                WHERE `id` = ?
            ");

            $update->execute([
                password_hash($password, PASSWORD_DEFAULT),
                $guru['id']
            ]);
        }

        hasil([
            'success' => true,
            'token' => buatToken((int) $guru['id']),
            'guru' => [
                'id' => (int) $guru['id'],
                'nama' => $guru['Nama'],
                'username' => $guru['Username']
            ]
        ]);
    }

    /* =================================
       AKSI SELANJUTNYA WAJIB LOGIN
    ================================= */

    $guruId = guruLogin();

    /* =================================
       PROFIL GURU
    ================================= */

    if ($aksi === 'profile') {

        $q = $pdo->prepare("
            SELECT `id`, `Nama`, `Username`
            FROM `guru`
            WHERE `id` = ?
        ");

        $q->execute([$guruId]);
        $guru = $q->fetch();

        if (!$guru) {
            hasil([
                'success' => false,
                'message' => 'Guru tidak ditemukan.'
            ], 404);
        }

        hasil([
            'success' => true,
            'guru' => [
                'id' => (int) $guru['id'],
                'nama' => $guru['Nama'],
                'username' => $guru['Username']
            ]
        ]);
    }

    /* =================================
       DATA KELAS
    ================================= */

    if ($aksi === 'classes') {

        $data = $pdo->query("
            SELECT
                `Id` AS id,
                `Nama kelas` AS nama
            FROM `kelas`
            ORDER BY `Nama kelas`
        ")->fetchAll();

        hasil([
            'success' => true,
            'data' => $data
        ]);
    }

    /* =================================
       DATA SISWA
    ================================= */

    if ($aksi === 'students') {

        $data = $pdo->query("
            SELECT
                s.`id`,
                s.`Nama` AS nama,
                s.`Nis` AS nis,
                s.`Kelas id` AS kelas_id,
                k.`Nama kelas` AS kelas
            FROM `siswa` s
            LEFT JOIN `kelas` k
                ON k.`Id` = s.`Kelas id`
            ORDER BY k.`Nama kelas`, s.`Nama`
        ")->fetchAll();

        hasil([
            'success' => true,
            'data' => $data
        ]);
    }

    /* =================================
       TAMBAH SISWA
    ================================= */

    if ($aksi === 'student_create' && $_SERVER['REQUEST_METHOD'] === 'POST') {

        $data = input();

        $nama = trim((string) ($data['nama'] ?? ''));
        $nis = trim((string) ($data['nis'] ?? ''));
        $kelasId = (int) ($data['kelas_id'] ?? 0);

        if ($nama === '' || $kelasId < 1) {
            hasil([
                'success' => false,
                'message' => 'Nama dan kelas wajib diisi.'
            ], 422);
        }

        $cek = $pdo->prepare("
            SELECT `Id`
            FROM `kelas`
            WHERE `Id` = ?
        ");

        $cek->execute([$kelasId]);

        if (!$cek->fetch()) {
            hasil([
                'success' => false,
                'message' => 'Kelas tidak ditemukan.'
            ], 422);
        }

        $q = $pdo->prepare("
            INSERT INTO `siswa`
                (`Nama`, `Nis`, `Kelas id`, `Created at`)
            VALUES (?, ?, ?, NOW())
        ");

        $q->execute([
            $nama,
            $nis,
            $kelasId
        ]);

        hasil([
            'success' => true,
            'id' => (int) $pdo->lastInsertId(),
            'message' => 'Siswa berhasil ditambahkan.'
        ]);
    }

    /* =================================
       HAPUS SISWA
    ================================= */

    if ($aksi === 'student_delete' && $_SERVER['REQUEST_METHOD'] === 'POST') {

        $data = input();
        $id = (int) ($data['id'] ?? 0);

        if ($id < 1) {
            hasil([
                'success' => false,
                'message' => 'ID siswa tidak valid.'
            ], 422);
        }

        $pdo->beginTransaction();

        $q = $pdo->prepare("
            DELETE FROM `absensi`
            WHERE `Siswa id` = ?
        ");

        $q->execute([$id]);

        $q = $pdo->prepare("
            DELETE FROM `siswa`
            WHERE `id` = ?
        ");

        $q->execute([$id]);

        $pdo->commit();

        hasil([
            'success' => true,
            'message' => 'Siswa berhasil dihapus.'
        ]);
    }

    /* =================================
       SIMPAN ABSENSI
    ================================= */

    if ($aksi === 'attendance_save' && $_SERVER['REQUEST_METHOD'] === 'POST') {

        $data = input();

        $siswaId = (int) ($data['student_id'] ?? 0);
        $tanggal = (string) ($data['tanggal'] ?? date('Y-m-d'));
        $status = (string) ($data['status'] ?? 'Hadir');

        $tanggalObj = DateTime::createFromFormat('!Y-m-d', $tanggal);

        if (
            $siswaId < 1 ||
            !$tanggalObj ||
            $tanggalObj->format('Y-m-d') !== $tanggal ||
            !in_array($status, ['Hadir', 'Izin', 'Sakit', 'Alpa'], true)
        ) {
            hasil([
                'success' => false,
                'message' => 'Data absensi tidak valid.'
            ], 422);
        }

        $cek = $pdo->prepare("
            SELECT `id`
            FROM `siswa`
            WHERE `id` = ?
        ");

        $cek->execute([$siswaId]);

        if (!$cek->fetch()) {
            hasil([
                'success' => false,
                'message' => 'Siswa tidak ditemukan.'
            ], 404);
        }

        $cek = $pdo->prepare("
            SELECT `Id`
            FROM `absensi`
            WHERE `Siswa id` = ?
              AND `Tanggal` = ?
            LIMIT 1
        ");

        $cek->execute([
            $siswaId,
            $tanggal
        ]);

        $absensiId = $cek->fetchColumn();

        if ($absensiId) {

            $q = $pdo->prepare("
                UPDATE `absensi`
                SET
                    `Guru id` = ?,
                    `Status` = ?
                WHERE `Id` = ?
            ");

            $q->execute([
                $guruId,
                $status,
                $absensiId
            ]);

        } else {

            $q = $pdo->prepare("
                INSERT INTO `absensi`
                    (`Siswa id`, `Guru id`, `Tanggal`, `Status`, `Created at`)
                VALUES (?, ?, ?, ?, NOW())
            ");

            $q->execute([
                $siswaId,
                $guruId,
                $tanggal,
                $status
            ]);
        }

        hasil([
            'success' => true,
            'message' => 'Absensi berhasil disimpan.'
        ]);
    }

    /* =================================
       REKAP HARIAN
    ================================= */

    if ($aksi === 'attendance') {

        $tanggal = $_GET['tanggal'] ?? date('Y-m-d');
        $kelasId = (int) ($_GET['kelas_id'] ?? 0);

        $sql = "
            SELECT
                a.`Id` AS id,
                a.`Siswa id` AS student_id,
                a.`Guru id` AS guru_id,
                a.`Tanggal` AS tanggal,
                a.`Status` AS status,
                s.`Nama` AS nama,
                s.`Nis` AS nis,
                s.`Kelas id` AS kelas_id,
                k.`Nama kelas` AS kelas
            FROM `absensi` a
            JOIN `siswa` s
                ON s.`id` = a.`Siswa id`
            LEFT JOIN `kelas` k
                ON k.`Id` = s.`Kelas id`
            WHERE a.`Tanggal` = ?
        ";

        $parameter = [$tanggal];

        if ($kelasId > 0) {
            $sql .= " AND s.`Kelas id` = ?";
            $parameter[] = $kelasId;
        }

        $sql .= " ORDER BY k.`Nama kelas`, s.`Nama`";

        $q = $pdo->prepare($sql);
        $q->execute($parameter);

        hasil([
            'success' => true,
            'data' => $q->fetchAll()
        ]);
    }

    /* =================================
       REKAP BULANAN
    ================================= */

    if ($aksi === 'monthly') {

        $bulan = $_GET['bulan'] ?? date('Y-m');
        $kelasId = (int) ($_GET['kelas_id'] ?? 0);

        if (!preg_match('/^\d{4}-(0[1-9]|1[0-2])$/', $bulan)) {
            hasil([
                'success' => false,
                'message' => 'Format bulan harus YYYY-MM.'
            ], 422);
        }

        $sql = "
            SELECT
                a.`Tanggal` AS tanggal,
                a.`Status` AS status,
                s.`id` AS student_id,
                s.`Nama` AS nama,
                s.`Nis` AS nis,
                s.`Kelas id` AS kelas_id,
                k.`Nama kelas` AS kelas
            FROM `absensi` a
            JOIN `siswa` s
                ON s.`id` = a.`Siswa id`
            LEFT JOIN `kelas` k
                ON k.`Id` = s.`Kelas id`
            WHERE DATE_FORMAT(a.`Tanggal`, '%Y-%m') = ?
        ";

        $parameter = [$bulan];

        if ($kelasId > 0) {
            $sql .= " AND s.`Kelas id` = ?";
            $parameter[] = $kelasId;
        }

        $sql .= " ORDER BY k.`Nama kelas`, s.`Nama`, a.`Tanggal`";

        $q = $pdo->prepare($sql);
        $q->execute($parameter);

        hasil([
            'success' => true,
            'data' => $q->fetchAll()
        ]);
    }

    /* =================================
       AKSI TIDAK DIKENAL
    ================================= */

    hasil([
        'success' => false,
        'message' => 'Aksi API tidak dikenal.'
    ], 404);

} catch (Throwable $e) {

    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }

    error_log('API Absensi: ' . $e->getMessage());

    hasil([
        'success' => false,
        'message' => 'Kesalahan server: ' . $e->getMessage()
    ], 500);
}
