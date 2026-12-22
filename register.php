<?php
// register.php
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/config/database.php';

if (!empty($_SESSION['user_id'])) {
    header('Location: index.php');
    exit;
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$titrePage = "Inscription — Gestion Église";
$erreur = '';
$succes = '';

$nom = '';
$email = '';
$rolesAutorises = ['secretaire', 'tresorier', 'pasteur'];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? '';
    if (!hash_equals($_SESSION['csrf_token'], $token)) {
        $erreur = "Jeton de sécurité invalide. Veuillez réessayer.";
    } else {
        $nom = trim($_POST['nom'] ?? '');
        $email = strtolower(trim($_POST['email'] ?? ''));
        $role = $_POST['role'] ?? 'secretaire';
        $motDePasse = $_POST['mot_de_passe'] ?? '';
        $confirmation = $_POST['confirmation'] ?? '';

        if ($nom === '' || $email === '' || $motDePasse === '') {
            $erreur = "Tous les champs marqués d'un * sont obligatoires.";
        } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $erreur = "Adresse e-mail invalide.";
        } elseif (!in_array($role, $rolesAutorises, true)) {
            $erreur = "Rôle sélectionné invalide.";
        } elseif (strlen($motDePasse) < 6) {
            $erreur = "Le mot de passe doit contenir au moins 6 caractères.";
        } elseif (!hash_equals($motDePasse, $confirmation)) {
            $erreur = "La confirmation du mot de passe ne correspond pas.";
        } else {
            $stmtCheck = $pdo->prepare("SELECT id FROM utilisateurs WHERE email = :email LIMIT 1");
            $stmtCheck->execute(['email' => $email]);

            if ($stmtCheck->fetch()) {
                $erreur = "Un compte existe déjà avec cette adresse e-mail.";
            } else {
                $hash = password_hash($motDePasse, PASSWORD_DEFAULT);

                $stmtInsert = $pdo->prepare("
                    INSERT INTO utilisateurs (nom, email, mot_de_passe, role)
                    VALUES (:nom, :email, :mot_de_passe, :role)
                ");
                $stmtInsert->execute([
                    'nom'          => $nom,
                    'email'        => $email,
                    'mot_de_passe' => $hash,
                    'role'         => $role,
                ]);

                $succes = "Votre compte a été créé. Vous pouvez maintenant vous connecter.";
                $nom = '';
                $email = '';
            }
        }
    }
}

require_once __DIR__ . '/includes/header.php';
?>

<div class="container py-5">
    <div class="row justify-content-center">
        <div class="col-md-6 col-lg-5">
            <div class="card border-0 shadow-sm">
                <div class="card-body p-4">
                    <h1 class="h4 mb-3 text-center">Créer un compte</h1>

                    <?php if ($erreur !== ''): ?>
                        <div class="alert alert-danger" role="alert">
                            <?= htmlspecialchars($erreur, ENT_QUOTES, 'UTF-8') ?>
                        </div>
                    <?php endif; ?>

                    <?php if ($succes !== ''): ?>
                        <div class="alert alert-success" role="alert">
                            <?= htmlspecialchars($succes, ENT_QUOTES, 'UTF-8') ?>
                            <div class="mt-2">
                                <a href="login.php" class="alert-link">Aller à la connexion</a>
                            </div>
                        </div>
                    <?php endif; ?>

                    <form method="POST" action="register.php" novalidate>
                        <input type="hidden" name="csrf_token"
                               value="<?= htmlspecialchars($_SESSION['csrf_token'], ENT_QUOTES, 'UTF-8') ?>">

                        <div class="mb-3">
                            <label for="nom" class="form-label">Nom complet *</label>
                            <input type="text" class="form-control" id="nom" name="nom"
                                   value="<?= htmlspecialchars($nom, ENT_QUOTES, 'UTF-8') ?>" required>
                        </div>

                        <div class="mb-3">
                            <label for="email" class="form-label">Adresse e-mail *</label>
                            <input type="email" class="form-control" id="email" name="email"
                                   value="<?= htmlspecialchars($email, ENT_QUOTES, 'UTF-8') ?>" required>
                        </div>

                        <div class="mb-3">
                            <label for="role" class="form-label">Rôle *</label>
                            <select class="form-select" id="role" name="role">
                                <option value="secretaire" selected>Secrétaire</option>
                                <option value="tresorier">Trésorier</option>
                                <option value="pasteur">Pasteur</option>
                            </select>
                        </div>

                        <div class="mb-3">
                            <label for="mot_de_passe" class="form-label">Mot de passe *</label>
                            <input type="password" class="form-control" id="mot_de_passe" name="mot_de_passe"
                                   minlength="6" required>
                            <div class="form-text">Minimum 6 caractères.</div>
                        </div>

                        <div class="mb-3">
                            <label for="confirmation" class="form-label">Confirmer le mot de passe *</label>
                            <input type="password" class="form-control" id="confirmation" name="confirmation"
                                   minlength="6" required>
                        </div>

                        <button type="submit" class="btn btn-primary w-100">S'inscrire</button>
                    </form>

                    <hr class="my-4">
                    <div class="text-center small">
                        Déjà inscrit ? <a href="login.php">Se connecter</a>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php require_once __DIR__ . '/includes/footer.php'; ?>
