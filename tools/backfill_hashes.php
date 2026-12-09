<?php
/*
 * One-time helper for accounts that were created BEFORE the "no duplicate full name / phone number" update.
 * Those rows have no name_hash / phone_hash yet (they cannot be calculated in SQL because the hashes use your APP_KEY),
 * so new sign-ups would not be compared against them.
 *
 * Run it ONCE, after running supabase/schema.sql, on a machine that has the same DATABASE_URL and APP_KEY as the app:
 *     php tools/backfill_hashes.php
 *
 * It only FILLS EMPTY hash columns. If two old accounts share a name or phone number, the second one is skipped and listed
 * (so you can decide which one to keep); nothing is deleted.
 */
if (PHP_SAPI !== 'cli') exit("Run this from the command line.\n");

require __DIR__ . '/../public/api/lib.php';

$pdo = db();
foreach (['users', 'users_nomfa'] as $t) {
    $rows = $pdo->query("SELECT id, full_name, phone, name_hash, phone_hash FROM $t ORDER BY id")->fetchAll();
    $done = 0; $skipped = [];
    foreach ($rows as $r) {
        $r = pii_open($r);
        $nh = $r['name_hash'] ?: (trim((string)$r['full_name']) !== '' ? name_hash('', '', (string)$r['full_name']) : null);
        $ph = $r['phone_hash'] ?: (trim((string)$r['phone']) !== '' ? phone_hash((string)$r['phone']) : null);
        if (($r['name_hash'] ?: null) === $nh && ($r['phone_hash'] ?: null) === $ph) continue;
        try {
            $pdo->prepare("UPDATE $t SET name_hash = ?, phone_hash = ? WHERE id = ?")->execute([$nh, $ph, $r['id']]);
            $done++;
        } catch (PDOException $e) {
            if (!is_duplicate($e)) throw $e;
            $skipped[] = $r['id'];
        }
    }
    echo "$t: filled $done row(s)";
    if ($skipped) echo "; SKIPPED (same name or phone as another account) ids: " . implode(', ', $skipped);
    echo "\n";
}
