<?php
header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: https://rahmadmayadi14.github.io');
header('Access-Control-Allow-Headers: Content-Type, Authorization');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

function hasil($data, $kode = 200) {
    http_response_code($kode);
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function input() {
    $raw = file_get_contents('php://input');
    $data = json_decode($raw, true);
    return is_array($data) ? $data : $_POST;
}

function koneksi() {
    static $pdo = null;
    if ($pdo instanceof PDO) return $pdo;

    $host = getenv('DB_HOST');
    $nama = getenv('DB_NAME');
    $user = getenv('DB_USER');
    $pass = getenv('DB_PASS');

    if (!$host || !$nama || !$user) {
        hasil(['success'=>false,'message'=>'Konfigurasi DB_HOST, DB_NAME, DB_USER belum lengkap.'],500);
    }

    try {
        $pdo = new PDO(
            "mysql:host=$host;dbname=$nama;charset=utf8mb4",
            $user,
            $pass ?: '',
            [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false
            ]
        );
        return $pdo;
    } catch (Throwable $e) {
        error_log('Database: '.$e->getMessage());
        hasil(['success'=>false,'message'=>'Koneksi database gagal. Periksa konfigurasi database.'],500);
    }
}

function token_buat($guru) {
    $secret = getenv('APP_SECRET') ?: 'ganti-secret-aplikasi';
    $payload = base64_encode(json_encode([
        'id'=>(int)$guru['id'],
        'nama'=>$guru['Nama'],
        'exp'=>time()+86400*7
    ]));
    $signature = hash_hmac('sha256',$payload,$secret);
    return $payload.'.'.$signature;
}

function guru_login() {
    $pdo = koneksi();
    $d = input();

    $username = trim($d['username'] ?? '');
    $password = (string)($d['password'] ?? '');

    if ($username === '' || $password === '') {
        hasil(['success'=>false,'message'=>'Username dan password wajib diisi.'],400);
    }

    $q = $pdo->prepare("SELECT * FROM guru WHERE Username = ? LIMIT 1");
    $q->execute([$username]);
    $guru = $q->fetch();

    if (!$guru || !password_verify($password,(string)$guru['Password'])) {
        hasil(['success'=>false,'message'=>'Username atau password salah.'],401);
    }

    hasil([
        'success'=>true,
        'token'=>token_buat($guru),
        'guru'=>[
            'id'=>(int)$guru['id'],
            'nama'=>$guru['Nama']
        ]
    ]);
}

function guru_dari_token() {
    $headers = function_exists('getallheaders') ? getallheaders() : [];
    $auth = $headers['Authorization'] ?? $headers['authorization'] ?? '';

    if (!preg_match('/Bearer\s+(.+)/i',$auth,$m)) {
        hasil(['success'=>false,'message'=>'Silakan login kembali.'],401);
    }

    $parts = explode('.',$m[1]);
    if (count($parts)!==2) {
        hasil(['success'=>false,'message'=>'Token tidak valid.'],401);
    }

    $secret = getenv('APP_SECRET') ?: 'ganti-secret-aplikasi';
    $expected = hash_hmac('sha256',$parts[0],$secret);

    if (!hash_equals($expected,$parts[1])) {
        hasil(['success'=>false,'message'=>'Token tidak valid.'],401);
    }

    $data = json_decode(base64_decode($parts[0]),true);

    if (!$data || ($data['exp'] ?? 0)<time()) {
        hasil(['success'=>false,'message'=>'Sesi login sudah berakhir.'],401);
    }

    return (int)$data['id'];
}

function jalankan() {
    $pdo = koneksi();
    $aksi = $_GET['aksi'] ?? '';

    if ($aksi === 'health') {
        hasil(['success'=>true,'message'=>'API Absensi aktif','database'=>'connected']);
    }

    if ($aksi === 'login') {
        guru_login();
    }

    $guruId = guru_dari_token();

    if ($aksi === 'profile') {
        $q=$pdo->prepare("SELECT id, Nama FROM guru WHERE id=?");
        $q->execute([$guruId]);
        hasil(['success'=>true,'guru'=>$q->fetch()]);
    }

    if ($aksi === 'kelas') {
        $q=$pdo->query("SELECT Id AS id, `Nama kelas` AS nama FROM kelas ORDER BY `Nama kelas`");
        hasil(['success'=>true,'data'=>$q->fetchAll()]);
    }

    if ($aksi === 'siswa') {
        $kelasId = $_GET['kelas_id'] ?? '';
        if ($kelasId !== '') {
            $q=$pdo->prepare("SELECT id, Nama AS nama, Nis AS nis, `Kelas id` AS kelas_id FROM siswa WHERE `Kelas id`=? ORDER BY Nama");
            $q->execute([$kelasId]);
        } else {
            $q=$pdo->query("SELECT id, Nama AS nama, Nis AS nis, `Kelas id` AS kelas_id FROM siswa ORDER BY Nama");
        }
        hasil(['success'=>true,'data'=>$q->fetchAll()]);
    }

    if ($aksi === 'siswa_create') {
        $d=input();
        if (empty($d['nama']) || empty($d['nis']) || empty($d['kelas_id'])) {
            hasil(['success'=>false,'message'=>'Nama, NIS, dan kelas wajib diisi.'],400);
        }

        $q=$pdo->prepare("INSERT INTO siswa (Nama,Nis,`Kelas id`) VALUES (?,?,?)");
        $q->execute([trim($d['nama']),trim($d['nis']),(int)$d['kelas_id']]);
        hasil(['success'=>true,'message'=>'Siswa berhasil ditambahkan.','id'=>$pdo->lastInsertId()]);
    }

    if ($aksi === 'siswa_delete') {
        $d=input();
        $id=(int)($d['id'] ?? 0);
        if (!$id) hasil(['success'=>false,'message'=>'ID siswa tidak valid.'],400);

        $q=$pdo->prepare("DELETE FROM siswa WHERE id=?");
        $q->execute([$id]);
        hasil(['success'=>true,'message'=>'Siswa berhasil dihapus.']);
    }

    if ($aksi === 'absensi_simpan') {
        $d=input();
        $siswaId=(int)($d['siswa_id'] ?? 0);
        $tanggal=$d['tanggal'] ?? date('Y-m-d');
        $status=$d['status'] ?? '';

        if (!$siswaId || !in_array($status,['Hadir','Izin','Sakit','Alpa'],true)) {
            hasil(['success'=>false,'message'=>'Data absensi tidak valid.'],400);
        }

        $cek=$pdo->prepare("SELECT id FROM siswa WHERE id=?");
        $cek->execute([$siswaId]);
        if (!$cek->fetch()) hasil(['success'=>false,'message'=>'Siswa tidak ditemukan.'],404);

        $q=$pdo->prepare("SELECT Id FROM absensi WHERE `Siswa id`=? AND `Guru id`=? AND Tanggal=? LIMIT 1");
        $q->execute([$siswaId,$guruId,$tanggal]);
        $ada=$q->fetch();

        if ($ada) {
            $u=$pdo->prepare("UPDATE absensi SET Status=? WHERE Id=?");
            $u->execute([$status,$ada['Id']]);
        } else {
            $i=$pdo->prepare("INSERT INTO absensi (`Siswa id`,`Guru id`,Tanggal,Status) VALUES (?,?,?,?)");
            $i->execute([$siswaId,$guruId,$tanggal,$status]);
        }

        hasil(['success'=>true,'message'=>'Absensi berhasil disimpan.']);
    }

    if ($aksi === 'absensi') {
        $tanggal=$_GET['tanggal'] ?? date('Y-m-d');
        $q=$pdo->prepare("
            SELECT a.Id AS id, a.`Siswa id` AS siswa_id,
                   s.Nama AS nama, s.Nis AS nis,
                   s.`Kelas id` AS kelas_id,
                   a.Tanggal AS tanggal, a.Status AS status
            FROM absensi a
            JOIN siswa s ON s.id=a.`Siswa id`
            WHERE a.`Guru id`=? AND a.Tanggal=?
            ORDER BY s.Nama
        ");
        $q->execute([$guruId,$tanggal]);
        hasil(['success'=>true,'data'=>$q->fetchAll()]);
    }

    if ($aksi === 'rekap_bulanan') {
        $bulan=$_GET['bulan'] ?? date('Y-m');
        $q=$pdo->prepare("
            SELECT s.id AS siswa_id,s.Nama AS nama,s.Nis AS nis,
                SUM(a.Status='Hadir') AS hadir,
                SUM(a.Status='Izin') AS izin,
                SUM(a.Status='Sakit') AS sakit,
                SUM(a.Status='Alpa') AS alpa
            FROM siswa s
            LEFT JOIN absensi a
                ON a.`Siswa id`=s.id
                AND a.`Guru id`=?
                AND DATE_FORMAT(a.Tanggal,'%Y-%m')=?
            GROUP BY s.id,s.Nama,s.Nis
            ORDER BY s.Nama
        ");
        $q->execute([$guruId,$bulan]);
        hasil(['success'=>true,'data'=>$q->fetchAll()]);
    }

    hasil(['success'=>false,'message'=>'Aksi API tidak dikenal.'],404);
}

try {
    jalankan();
} catch (Throwable $e) {
    error_log('API Absensi: '.$e->getMessage());
    hasil(['success'=>false,'message'=>'Terjadi kesalahan pada server. Periksa log server.'],500);
}
