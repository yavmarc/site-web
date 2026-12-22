<?php

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// Si l'utilisateur est déjà connecté
if (!empty($_SESSION['user_id'])) {
    header('Location: admin/dashboard.php');
    exit;
}

// Connexion à la base de données
require_once __DIR__ . '/config/database.php';

$erreur = '';
$email = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email    = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';

    if ($email === '' || $password === '') {
        $erreur = "Veuillez renseigner votre adresse e-mail et votre mot de passe.";
    } else {
        $stmt = $pdo->prepare("
            SELECT id, nom, email, mot_de_passe, role
            FROM utilisateurs
            WHERE email = :email
            LIMIT 1
        ");
        $stmt->execute(['email' => $email]);
        $utilisateur = $stmt->fetch(PDO::FETCH_ASSOC);

        if ($utilisateur) {
            $hashEnBase = $utilisateur['mot_de_passe'];

            // Vérifie soit un hash password_hash(), soit un mot de passe en clair (pour vos tests)
            $motDePasseValide = password_verify($password, $hashEnBase) || ($password === $hashEnBase);

            if ($motDePasseValide) {
                session_regenerate_id(true);
                $_SESSION['user_id']   = (int) $utilisateur['id'];
                $_SESSION['user_nom']  = $utilisateur['nom'] ?? '';
                $_SESSION['user_role'] = $utilisateur['role'] ?? 'admin';

                header('Location: admin/dashboard.php');
                exit;
            }
        }

        $erreur = "Identifiants incorrects.";
    }
}

$nomEglise  = "Église Nouvelle Alliance";
$titrePage  = "Connexion — " . $nomEglise;
$classeBody = "has-bg-photo";

require_once __DIR__ . '/includes/header.php';
?>

<div class="container py-4">
    <div class="row justify-content-center">
        <div class="col-md-5 col-lg-4">
            <div class="card border-0 shadow">
                <div class="card-body p-4">
                    <h1 class="h4 fw-bold text-center mb-3">Connexion Admin</h1>

                    <?php if ($erreur !== ''): ?>
                        <div class="alert alert-danger small py-2" role="alert">
                            <?= htmlspecialchars($erreur, ENT_QUOTES, 'UTF-8') ?>
                        </div>
                    <?php endif; ?>

                    <form method="POST" action="login.php" novalidate>
                        <div class="mb-3">
                            <label for="email" class="form-label small fw-semibold">Adresse e-mail</label>
                            <input type="email" class="form-control" id="email" name="email"
                                   value="<?= htmlspecialchars($email, ENT_QUOTES, 'UTF-8') ?>" required autofocus>
                        </div>

                        <div class="mb-3">
                            <label for="password" class="form-label small fw-semibold">Mot de passe</label>
                            <input type="password" class="form-control" id="password" name="password" required>
                        </div>

                        <button type="submit" class="btn btn-primary w-100">Se connecter</button>
                    </form>
                </div>
            </div>
        </div>
    </div>
</div>

<?php require_once __DIR__ . '/includes/footer.php'; ?>
