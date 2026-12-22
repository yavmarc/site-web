<?php
// public/init_admin.php
require_once __DIR__ . '/../config/database.php';

$nom      = 'Marc';
$email    = 'marc@eglise.local';
$password = '12345';
$role     = 'admin';

$hash = password_hash($password, PASSWORD_DEFAULT);

try {
    // Crée la table si elle n'existe pas encore (adapter si ta structure diffère)
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS utilisateurs (
            id INT AUTO_INCREMENT PRIMARY KEY,
            nom VARCHAR(120) NOT NULL,
            email VARCHAR(190) NOT NULL UNIQUE,
            mot_de_passe VARCHAR(255) NOT NULL,
            role VARCHAR(50) NOT NULL DEFAULT 'admin',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    ");

    $stmt = $pdo->prepare("SELECT id FROM utilisateurs WHERE email = :email LIMIT 1");
    $stmt->execute(['email' => $email]);
    $existant = $stmt->fetch();

    if ($existant) {
        $update = $pdo->prepare("
            UPDATE utilisateurs
            SET nom = :nom, mot_de_passe = :mot_de_passe, role = :role
            WHERE id = :id
        ");
        $update->execute([
            'nom'          => $nom,
            'mot_de_passe' => $hash,
            'role'         => $role,
            'id'           => $existant['id'],
        ]);
        $message = "Compte administrateur mis à jour.";
    } else {
        $insert = $pdo->prepare("
            INSERT INTO utilisateurs (nom, email, mot_de_passe, role)
            VALUES (:nom, :email, :mot_de_passe, :role)
        ");
        $insert->execute([
            'nom'          => $nom,
            'email'        => $email,
            'mot_de_passe' => $hash,
            'role'         => $role,
        ]);
        $message = "Compte administrateur créé.";
    }

    echo "<h3>" . htmlspecialchars($message, ENT_QUOTES, 'UTF-8') . "</h3>";
    echo "<p><strong>Nom :</strong> " . htmlspecialchars($nom, ENT_QUOTES, 'UTF-8') . "</p>";
    echo "<p><strong>E-mail :</strong> " . htmlspecialchars($email, ENT_QUOTES, 'UTF-8') . "</p>";
    echo "<p><strong>Mot de passe :</strong> " . htmlspecialchars($password, ENT_QUOTES, 'UTF-8') . "</p>";
    echo '<p><a href="../login.php">Aller à la page de connexion</a></p>';
} catch (Throwable $e) {
    http_response_code(500);
    echo "Erreur : " . htmlspecialchars($e->getMessage(), ENT_QUOTES, 'UTF-8');
}
