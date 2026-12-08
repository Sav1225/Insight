<?php
/*
 * Copies the data of your old XAMPP MySQL database into a SQL file that Supabase (Postgres) can import.
 * Only needs PHP's pdo_mysql, which XAMPP already has. Nothing is changed in MySQL (read only).
 *
 *   C:\xampp\php\php.exe tools\export_mysql_to_supabase.php
 *   (optional)  ... export_mysql_to_supabase.php [mysql-dsn] [user] [password] [output-file]
 *
 * Defaults: mysql:host=127.0.0.1;port=3306;dbname=insight;charset=utf8mb4  user root  empty password  -> data.sql
 *
 * Then: Supabase -> SQL Editor -> run supabase/schema.sql FIRST, then paste/run data.sql.
 * The file holds password hashes and encrypted personal data. Delete it when you are done.
 */
if (PHP_SAPI !== 'cli') exit("Run this from the command line.\n");

$dsn  = $argv[1] ?? 'mysql:host=127.0.0.1;port=3306;dbname=insight;charset=utf8mb4';
$user = $argv[2] ?? 'root';
$pass = $argv[3] ?? '';
$outFile = $argv[4] ?? 'data.sql';

// Parents first so the foreign keys are satisfied.
$tables = [
    'users'          => ['id','full_name','email','email_enc','phone','username','password_hash','question','answer_hash','totp_secret_enc','totp_last_step','created_at'],
    'recovery_codes' => ['id','user_id','code_hash','used_at'],
    'users_nomfa'    => ['id','full_name','email','email_enc','phone','phone_hash','username','password_hash','created_at'],
    'passkeys'       => ['id','user_id','cred_hash','cred_id','public_key','alg','sign_count','transports','label','created_at','last_used_at'],
    'login_attempts' => ['scope','fails','strikes','locked_until'],
];
$intCols = ['id','user_id','totp_last_step','alg','sign_count','fails','strikes','locked_until'];

try {
    $src = new PDO($dsn, $user, $pass, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
} catch (PDOException $e) {
    exit("Cannot connect to MySQL: " . $e->getMessage() . "\nIs MySQL running in the XAMPP Control Panel?\n");
}

function q(mixed $v, bool $isInt): string
{
    if ($v === null) return 'NULL';
    if ($isInt) return (string)(int)$v;
    return "'" . str_replace("'", "''", (string)$v) . "'";      // standard_conforming_strings is on in Supabase: only quotes need doubling
}
function has_col(PDO $pdo, string $t, string $c): bool
{
    try { $pdo->query("SELECT `$c` FROM `$t` LIMIT 1"); return true; } catch (PDOException $e) { return false; }
}

$sql = "-- inSight data export " . gmdate('c') . "\n-- Run supabase/schema.sql first.\nbegin;\n";
$counts = [];
foreach ($tables as $t => $cols) {
    try { $src->query("SELECT 1 FROM `$t` LIMIT 1"); } catch (PDOException $e) { $counts[$t] = 'table not found (skipped)'; continue; }
    $use = array_values(array_filter($cols, fn($c) => has_col($src, $t, $c)));     // older databases may lack newer columns
    $n = 0;
    foreach ($src->query('SELECT `' . implode('`,`', $use) . '` FROM `' . $t . '`') as $row) {
        $vals = [];
        foreach ($use as $c) $vals[] = q($row[$c], in_array($c, $intCols, true));
        $sql .= 'insert into public.' . $t . ' (' . implode(',', $use) . ') values (' . implode(',', $vals) . ") on conflict do nothing;\n";
        $n++;
    }
    $counts[$t] = $n;
    if (in_array('id', $use, true)) {
        $sql .= "select setval(pg_get_serial_sequence('public.$t','id'), greatest((select coalesce(max(id),0) from public.$t), 1), (select count(*) > 0 from public.$t));\n";
    }
}
$sql .= "commit;\n";
file_put_contents($outFile, $sql);

echo "Wrote $outFile\n";
foreach ($counts as $t => $n) echo str_pad($t, 16) . (is_int($n) ? "$n row(s)" : $n) . "\n";
echo "\nREMEMBER: set APP_KEY on your server to the content of your old api/secret.key, otherwise the encrypted\nnames / emails / phones / authenticator secrets in this file cannot be read.\n";
