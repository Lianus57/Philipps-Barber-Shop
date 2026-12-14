# Philipps Barber Shop – The Game

Barber-Shop-Spiel mit 3D-Studio, Kunden, Werkzeugen, Shop und Passkey-Anmeldung.

## Passkey-Version bereitstellen

Die bisherige Render-Seite ist eine statische Website. Echte Passkeys benötigen zusätzlich einen Node-Web-Service und eine PostgreSQL-Datenbank.

1. Eine Datenbank in Supabase erstellen und die PostgreSQL-Verbindungs-URI (am besten Session Pooler) kopieren.
2. In Render **New → Blueprint** wählen und dieses GitHub-Repository verbinden. Render liest die `render.yaml` und erstellt den Web-Service `philipps-barber-shop-passkeys`.
3. Beim neuen Render-Service unter **Environment** die Variable `DATABASE_URL` mit der Supabase-Verbindungs-URI setzen. Die übrigen geheimen Werte werden von Render erzeugt.
4. Den Service neu deployen. Danach die neue Adresse öffnen: https://philipps-barber-shop-passkeys.onrender.com/

Der Server erstellt seine Tabellen beim ersten Start automatisch. Passkeys benötigen HTTPS und funktionieren nur auf der konfigurierten Domain.

## Admin-Konto

Bei der ersten Registrierung von `KNG_Lianus` wird einmalig der Wert von `ADMIN_SETUP_SECRET` aus den Environment-Einstellungen des neuen Render-Services abgefragt. Diesen Code geheim halten. Das Admin-Konto kann anschließend Passkeys verwenden.

## Alten Spielstand übernehmen

Die alte statische Seite und ihre Browserdaten bleiben zunächst bestehen:

1. Die bisherige Seite öffnen: https://philipps-barber-shop.onrender.com/
2. Mit dem bisherigen lokalen Konto anmelden und **Spielstand exportieren** drücken.
3. Die neue Passkey-Seite öffnen, denselben Nutzernamen registrieren und den Passkey erstellen.
4. Danach die JSON-Datei unter **Spielstand übernehmen** importieren.

Der Export enthält den Spielstand, aber kein Passwort und keinen Passwort-Hash. Die alte Seite bleibt vorerst als Rückfallebene bestehen.

## Kosten und Free-Tier-Hinweise

Die Render-Web-App kann im Free-Tarif laufen und schläft bei längerer Inaktivität ein. Supabase Free stellt eine PostgreSQL-Datenbank mit begrenztem Speicher bereit, kann Projekte nach einer Woche mit zu wenig Aktivität pausieren. Die Daten bleiben beim Pausieren erhalten. Für einen dauerhaft verfügbaren Dienst und verlässliche Backups können später kostenpflichtige Pläne nötig werden.
