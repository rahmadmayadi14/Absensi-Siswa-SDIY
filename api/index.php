
<?php
declare(strict_types=1);

header("Content-Type: application/json; charset=UTF-8");

<?php
declare(strict_types=1);

header("Content-Type: application/json; charset=UTF-8");
header("Access-Control-Allow-Origin: https://rahmadmayadi14.github.io");
header("Access-Control-Allow-Methods: GET, POST, OPTIONS");
header("Access-Control-Allow-Headers: Content-Type, Authorization");

if ($_SERVER["REQUEST_METHOD"] === "OPTIONS") {
    http_response_code(204);
    exit;
}

function send($data, int $status = 200): void {
    http_response_code($status);
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function db(): PDO {
    static $pdo = null;
    if ($pdo) return $pdo;

    $host = getenv("DB_HOST");
    $name = getenv("DB_NAME");
    $user = getenv("DB_USER");
    $pass = getenv("DB_PASS");

    if (!$host || !$name || !$user) {
        throw new Exception("Konfigurasi MySQL belum lengkap.");
    }

    $pdo = new PDO(
        "mysql:host=$host;dbname=$name;charset=utf8mb4",
        $user,
        $pass,
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC
        ]
    );

    return $pdo;
}

function body(): array {
    $data = json_decode(file_get_contents("php://input"), true);
    return is_array($data) ? $data : [];
}

function secret(): string {
    $value = getenv("APP_SECRET");
    if (!$value) throw new Exception("APP_SECRET belum diatur.");
    return $value;
}

function makeToken(int $id): string {
    $payload = rtrim(strtr(base64_encode(json_encode([
        "id" => $id,
        "exp" => time() + 604800
    ])), "+/", "-_"), "=");

    return $payload . "." . hash_hmac("sha256", $payload, secret());
}

function auth(): int {
    $header = $_SERVER["HTTP_AUTHORIZATION"] ?? "";

    if (!preg_match('/Bearer\s+(.+)/i', $header, $m)) {
        send(["success" => false, "message" => "Belum login."], 401);
    }

    $parts = explode(".", trim($m[1]));
    if (count($parts) !== 2) {
        send(["success" => false, "message" => "Token tidak valid."], 401);
    }

    [$payload, $signature] = $parts;

    if (!hash_equals(hash_hmac("sha256", $payload, secret()), $signature)) {
        send(["success" => false, "message" => "Token tidak valid."], 401);
    }

    $decoded = base64_decode(strtr($payload, "-_", "+/"), true);
    $info = $decoded ? json_decode($decoded, true) : null;

    if (!is_array($info) || empty($info["id"]) || ($info["exp"] ?? 0) < time()) {
        send(["success" => false, "message" => "Sesi berakhir."], 401);
    }

    return (int) $info["id"];
}

try {
    $pdo = db();
    $action = $_GET["action"] ?? "";
    $data = body();

    if ($action === "health") {
        send(["success" => true, "message" => "API dan MySQL terhubung."]);
    }

    if ($action === "login") {
        $username = trim((string)($data["username"] ?? ""));
        $password = (string)($data["password"] ?? "");

        if ($username === "" || $password === "") {
            send(["success" => false, "message" => "Username dan password wajib diisi."], 422);
        }

        $stmt = $pdo->prepare(
            "SELECT `Id`, `Nama`, `Username`, `Password`
             FROM `Guru` WHERE `Username` = ? LIMIT 1"
        );
        $stmt->execute([$username]);
        $guru = $stmt->fetch();

        if (!$guru) {
            send(["success" => false, "message" => "Username atau password salah."], 401);
        }

        $stored = (string)$guru["Password"];
        $hashed = password_get_info($stored)["algo"] !== null;

        $valid = $hashed
            ? password_verify($password, $stored)
            : hash_equals($stored, $password);

        if (!$valid) {
            send(["success" => false, "message" => "Username atau password salah."], 401);
        }

        if (!$hashed) {
            $update = $pdo->prepare(
                "UPDATE `Guru` SET `Password` = ? WHERE `Id` = ?"
            );
            $update->execute([
                password_hash($password, PASSWORD_DEFAULT),
                $guru["Id"]
            ]);
        }

        send([
            "success" => true,
            "message" => "Login berhasil.",
            "token" => makeToken((int)$guru["Id"]),
            "guru" => [
                "id" => (int)$guru["Id"],
                "nama" => $guru["Nama"],
                "username" => $guru["Username"]
            ]
        ]);
    }

    $guruId = auth();

    if ($action === "profile") {
        $stmt = $pdo->prepare(
            "SELECT `Id`, `Nama`, `Username` FROM `Guru` WHERE `Id` = ?"
        );
        $stmt->execute([$guruId]);
        send(["success" => true, "guru" => $stmt->fetch()]);
    }

    if ($action === "classes") {
        $stmt = $pdo->query(
            "SELECT `Id`, `Nama kelas` FROM `Kelas` ORDER BY `Nama kelas`"
        );
        send(["success" => true, "data" => $stmt->fetchAll()]);
    }


    // DAFTAR SISWA
    if ($action === "students") {
        $stmt = $pdo->query(
            "SELECT S.`Id`, S.`Nama`, S.`Nis`, S.`Kelas id`,
                    K.`Nama kelas`
             FROM `Siswa` S
             LEFT JOIN `Kelas` K ON K.`Id` = S.`Kelas id`
             ORDER BY K.`Nama kelas`, S.`Nama`"
        );

        send(["success" => true, "data" => $stmt->fetchAll()]);
    }

    // TAMBAH SISWA
    if ($action === "student_create") {
        $nama = trim((string)($data["nama"] ?? ""));
        $nis = trim((string)($data["nis"] ?? ""));
        $kelasId = (int)($data["kelas_id"] ?? 0);

        if ($nama === "" || $kelasId < 1) {
            send(["success" => false, "message" => "Nama dan kelas wajib diisi."], 422);
        }

        $check = $pdo->prepare(
            "SELECT `Id` FROM `Kelas` WHERE `Id` = ?"
        );
        $check->execute([$kelasId]);

        if (!$check->fetch()) {
            send(["success" => false, "message" => "Kelas tidak ditemukan."], 404);
        }

        $stmt = $pdo->prepare(
            "INSERT INTO `Siswa` (`Nama`, `Nis`, `Kelas id`)
             VALUES (?, ?, ?)"
        );
        $stmt->execute([$nama, $nis, $kelasId]);

        send([
            "success" => true,
            "message" => "Siswa berhasil ditambahkan.",
            "id" => (int)$pdo->lastInsertId()
        ]);
    }

    // HAPUS SISWA
    if ($action === "student_delete") {
        $id = (int)($data["id"] ?? 0);

        if ($id < 1) {
            send(["success" => false, "message" => "ID siswa tidak valid."], 422);
        }

        $stmt = $pdo->prepare(
            "SELECT `Id` FROM `Siswa` WHERE `Id` = ?"
        );
        $stmt->execute([$id]);

        if (!$stmt->fetch()) {
            send(["success" => false, "message" => "Siswa tidak ditemukan."], 404);
        }

        $pdo->beginTransaction();

        try {
            $delAttendance = $pdo->prepare(
                "DELETE FROM `Absensi` WHERE `Siswa id` = ?"
            );
            $delAttendance->execute([$id]);

            $delStudent = $pdo->prepare(
                "DELETE FROM `Siswa` WHERE `Id` = ?"
            );
            $delStudent->execute([$id]);

            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }

        send(["success" => true, "message" => "Siswa berhasil dihapus."]);
    }

    // SIMPAN ABSENSI
    if ($action === "attendance_save") {
        $studentId = (int)($data["siswa_id"] ?? 0);
        $tanggal = trim((string)($data["tanggal"] ?? date("Y-m-d")));
        $status = trim((string)($data["status"] ?? ""));

        $allowed = ["Hadir", "Izin", "Sakit", "Alpa"];

        if ($studentId < 1 || !in_array($status, $allowed, true)) {
            send(["success" => false, "message" => "Data absensi tidak valid."], 422);
        }

        $date = DateTime::createFromFormat("!Y-m-d", $tanggal);

        if (!$date || $date->format("Y-m-d") !== $tanggal) {
            send(["success" => false, "message" => "Tanggal tidak valid."], 422);
        }

        $check = $pdo->prepare(
            "SELECT `Id` FROM `Siswa` WHERE `Id` = ?"
        );
        $check->execute([$studentId]);

        if (!$check->fetch()) {
            send(["success" => false, "message" => "Siswa tidak ditemukan."], 404);
        }

        $find = $pdo->prepare(
            "SELECT `Id` FROM `Absensi`
             WHERE `Siswa id` = ? AND `Tanggal` = ?
             LIMIT 1"
        );
        $find->execute([$studentId, $tanggal]);
        $existing = $find->fetch();

        if ($existing) {
            $stmt = $pdo->prepare(
                "UPDATE `Absensi`
                 SET `Guru id` = ?, `Status` = ?
                 WHERE `Id` = ?"
            );
            $stmt->execute([$guruId, $status, $existing["Id"]]);
        } else {
            $stmt = $pdo->prepare(
                "INSERT INTO `Absensi`
                 (`Siswa id`, `Guru id`, `Tanggal`, `Status`)
                 VALUES (?, ?, ?, ?)"
            );
            $stmt->execute([$studentId, $guruId, $tanggal, $status]);
        }

        send(["success" => true, "message" => "Absensi berhasil disimpan."]);
    }

    // DAFTAR ABSENSI
    if ($action === "attendance") {
        $tanggal = trim((string)($_GET["tanggal"] ?? date("Y-m-d")));
        $kelasId = (int)($_GET["kelas_id"] ?? 0);

        $sql = "SELECT
                    A.`Id`,
                    A.`Siswa id`,
                    A.`Guru id`,
                    A.`Tanggal`,
                    A.`Status`,
                    S.`Nama` AS `Nama siswa`,
                    S.`Nis`,
                    S.`Kelas id`,
                    K.`Nama kelas`,
                    G.`Nama` AS `Nama guru`
                FROM `Absensi` A
                JOIN `Siswa` S ON S.`Id` = A.`Siswa id`
                LEFT JOIN `Kelas` K ON K.`Id` = S.`Kelas id`
                LEFT JOIN `Guru` G ON G.`Id` = A.`Guru id`
                WHERE A.`Tanggal` = ?";

        $params = [$tanggal];

        if ($kelasId > 0) {
            $sql .= " AND S.`Kelas id` = ?";
            $params[] = $kelasId;
        }

        $sql .= " ORDER BY K.`Nama kelas`, S.`Nama`";

        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);

        send(["success" => true, "data" => $stmt->fetchAll()]);
    }

    // LAPORAN BULANAN
    if ($action === "monthly") {
        $bulan = trim((string)($_GET["bulan"] ?? date("Y-m")));

        if (!preg_match('/^\d{4}-\d{2}$/', $bulan)) {
            send(["success" => false, "message" => "Format bulan harus YYYY-MM."], 422);
        }

        $kelasId = (int)($_GET["kelas_id"] ?? 0);

        $sql = "SELECT
                    A.`Tanggal`,
                    A.`Status`,
                    S.`Id` AS `Siswa id`,
                    S.`Nama` AS `Nama siswa`,
                    S.`Nis`,
                    K.`Nama kelas`,
                    G.`Nama` AS `Nama guru`
                FROM `Absensi` A
                JOIN `Siswa` S ON S.`Id` = A.`Siswa id`
                LEFT JOIN `Kelas` K ON K.`Id` = S.`Kelas id`
                LEFT JOIN `Guru` G ON G.`Id` = A.`Guru id`
                WHERE DATE_FORMAT(A.`Tanggal`, '%Y-%m') = ?";

        $params = [$bulan];

        if ($kelasId > 0) {
            $sql .= " AND S.`Kelas id` = ?";
            $params[] = $kelasId;
        }

        $sql .= " ORDER BY A.`Tanggal`, K.`Nama kelas`, S.`Nama`";

        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);

        send(["success" => true, "data" => $stmt->fetchAll()]);
    }

    // ACTION TIDAK DIKENAL
    send([
        "success" => false,
        "message" => "Action API tidak dikenal: " . $action
    ], 404);

} catch (Throwable $e) {
    error_log("API Absensi: " . $e->getMessage());

    send([
        "success" => false,
        "message" => "Terjadi kesalahan pada server. Periksa konfigurasi database dan log server."
    ], 500);
}

