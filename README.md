# Moniteur 24/24h — Session d'examen Elogha (UAE)

Surveille automatiquement `GET https://elogha-sup.uae.ac.ma/student/exam-session/active` toutes les **60 secondes** en arrière-plan et vous alerte immédiatement dès qu'un examen devient actif (`session != null`).

## Mise en route (3 étapes simples)

### Étape 1 — Configurer l'envoi d'alerte dans `.env`
Ouvrez le fichier `.env` dans ce dossier :
- **Pour recevoir un email sur votre adresse `@etu.uae.ac.ma`** :
  1. Activez la validation en 2 étapes sur votre compte Google.
  2. Créez un **Mot de passe d'application** (16 caractères) sur : https://myaccount.google.com/apppasswords
  3. Remplissez dans `.env` :
     ```env
     ALERT_EMAIL_TO=votre.email@etu.uae.ac.ma
     SMTP_USER=votre.email@etu.uae.ac.ma
     SMTP_PASSWORD=xxxx xxxx xxxx xxxx
     ```
- **Bonus recommandé (Notification Push téléphone gratuite en 10 secondes)** :
  1. Installez l'application gratuite **ntfy** sur votre téléphone (Android / iOS).
  2. Abonnez-vous à un nom privé (ex. `uae-elogha-secret-9472`).
  3. Mettez exactement ce nom dans `NTFY_TOPIC` dans `.env`.

### Étape 2 — Tester l'alerte
Double-cliquez sur **`3_Tester_Alerte.bat`** pour vérifier immédiatement la réception de l'email (et la notification téléphone si `ntfy` est activé).

### Étape 3 — Connecter votre session Elogha & lancer la surveillance 24/24h
1. Double-cliquez sur **`1_Connecter_Elogha.bat`** : une fenêtre Chrome s'ouvre sur Elogha → connectez-vous une seule fois avec votre compte Google `@etu.uae.ac.ma` → dès que votre espace s'affiche, la session est enregistrée et vérifiée automatiquement.
2. Double-cliquez sur **`2_Lancer_Surveillance_24h.bat`** (mode visible) **ou** sur **`4_Activer_Demarrage_Auto_Windows.bat`** (mode 100 % silencieux en arrière-plan dès l'allumage du PC).

> **En cas d'expiration de session** : le moniteur vous envoie automatiquement une alerte « Session expirée ». Il suffit alors de relancer `1_Connecter_Elogha.bat` (la surveillance reprend automatiquement sans redémarrer).
