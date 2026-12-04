# Schutz des eigenen Internetauftritts

| Angabe | Wert |
|---|---|
| Version | [1.0] |
| Gültig ab | [TT.MM.JJJJ] |
| Freigegeben durch | [Name, Geschäftsführung] |
| Nächste Überprüfung | [TT.MM.JJJJ] |

*(Funktions-)Bezeichnungen, die in der männlichen Form genannt werden, beziehen sich auf weibliche und männliche Personen gleichermaßen.*

Dieser Leitfaden ergänzt die [Informationssicherheits-Richtlinie](it_sec_policy.md) und richtet sich an alle, die für die Webseite des Unternehmens verantwortlich sind – interne Mitarbeiter ebenso wie beauftragte Agenturen oder IT-Dienstleister.

Die technisch notwendigen Schritte für einen nachhaltigen und sicheren Webauftritt mit einem CMS (Content-Management-System) lassen sich auf folgende Punkte zusammenfassen:

- klare Zuständigkeiten
- die Wahl des passenden Hosting-Produkts
- eine gut geschützte Domain inklusive E-Mail-Schutz
- Benutzerrechte und Passwortsicherheit
- automatische und getestete Datensicherungen
- Anzahl und Qualität der installierten Themes und Plug-ins
- regelmäßige Updates
- Überwachung auf Malware, Dateiänderungen und Erreichbarkeit
- ein Notfallplan für den Fall eines Angriffs

---

## Inhalt

1. [Zuständigkeiten](#1-zuständigkeiten)
2. [Wahl des passenden Hosting-Produkts](#2-wahl-des-passenden-hosting-produkts)
3. [Schutz der Domain](#3-schutz-der-domain)
4. [Benutzerrechte und Passwortsicherheit](#4-benutzerrechte-und-passwortsicherheit)
   - [4.1 Absicherung der Anmeldung](#41-absicherung-der-anmeldung)
5. [Datensicherung](#5-datensicherung)
6. [Anzahl und Qualität der installierten Themes und Plug-ins](#6-anzahl-und-qualität-der-installierten-themes-und-plug-ins)
   - [6.1 Woran erkenne ich ein vertrauenswürdiges Plug-in?](#61-woran-erkenne-ich-ein-vertrauenswürdiges-plug-in)
   - [6.2 Bezahlte Plug-ins](#62-bezahlte-plug-ins)
7. [Regelmäßige Updates](#7-regelmäßige-updates)
8. [Überwachung](#8-überwachung)
9. [Notfallplan bei einem Angriff](#9-notfallplan-bei-einem-angriff)

---

## 1 Zuständigkeiten

Webseiten werden in der Regel gehackt, weil sich niemand verantwortlich fühlt und sie deshalb nicht gewartet werden. Folgende Punkte sollten daher geklärt sein:

- Es ist festgelegt, wer die Webseite wartet (interner Mitarbeiter oder externer Dienstleister) und wer ihn vertritt.
- Bei externer Betreuung besteht ein Wartungsvertrag, der Updates, Datensicherungen und Reaktionszeiten im Notfall regelt.
- Alle Zugangsdaten (Hosting, Domain, CMS, Datenbank) gehören dem Unternehmen und sind im Passwortmanager des Unternehmens hinterlegt. Das Unternehmen hat jederzeit selbst Zugriff – auch ohne die Agentur.
- Es gibt eine aktuelle Dokumentation: CMS-Version, installierte Themes und Plug-ins, Lizenzen und deren Ablaufdaten.
- Zugänge von Agenturen und Dienstleistern werden nach Projektende bzw. Vertragsende entfernt.
- Bei einem Wechsel der Agentur oder am Vertragsende übergibt der bisherige Dienstleister vollständig alle Daten, Datensicherungen, Lizenzen und Zugänge. Diese Pflicht ist bereits im Wartungsvertrag geregelt.

## 2 Wahl des passenden Hosting-Produkts

Hosting-Provider und Hosting-Produkte gibt es viele. Dabei variieren die Preise und die zugesicherten Leistungen stark. Für Laien ist es meist nicht einfach, das passende Hosting-Produkt zu finden, da die prominent platzierten Kennzahlen oftmals wenig über die tatsächlichen Leistungen aussagen. Die folgenden Punkte sollten bei der Wahl des Hosting-Produkts berücksichtigt werden:

- Wie viele Besucher pro Tag/Stunde werden erwartet und welche Datenmengen sind geplant (z. B. Download großer Dateien)?
- Um welche Art von Anwendung handelt es sich (kleine Webseite, Onlineshop, Plattform etc.)?
- Wie viel Speicherplatz wird benötigt (auch bei SSDs gibt es Unterschiede in der Performance)?
- Serverstandort in der EU bzw. im EWR (DSGVO)
- Support: Achtung, hier gibt es enorme Unterschiede bei Erreichbarkeit und Reaktionszeiten.
- zugesicherte Ressourcen (Traffic, CPU, RAM etc.), DDoS-Schutz und Virenscan
- TLS-Zertifikate (HTTPS), idealerweise mit automatischer Verlängerung; unverschlüsselte Aufrufe werden automatisch auf HTTPS umgeleitet
- HSTS (HTTP Strict Transport Security) ist aktiviert (siehe [Domain Security](../../domain_security/domain_sec.md#5-hsts)). Weitere Sicherheitsheader und eine Web Application Firewall (WAF) werden bei Bedarf eingesetzt, z. B. bei Onlineshops oder Kundenportalen.
- eine vom Hersteller noch unterstützte PHP-Version sowie eine aktuelle Datenbank, jeweils mit regelmäßigen Updates
- Dateizugriff nur über verschlüsselte Verbindungen (SFTP oder SSH); unverschlüsseltes FTP ist deaktiviert
- automatische Datensicherungen durch den Hoster inklusive einfacher Wiederherstellung
- ein Testsystem (Staging), um Updates und Änderungen vorab zu prüfen
- Das Testsystem ist passwortgeschützt, für Suchmaschinen gesperrt und wird genauso aktuell gehalten wie die Webseite. Nicht mehr benötigte Testsysteme werden gelöscht.
- Verträge: Auftragsverarbeitungsvertrag (AVV) und Service Level Agreement (SLA)

## 3 Schutz der Domain

Eine gekaperte oder ausgelaufene Domain wiegt oft schwerer als eine gehackte Webseite: Webseite und E-Mail sind dann nicht mehr erreichbar oder werden von Dritten übernommen. Ohne Schutz der E-Mail-Domain können Betrüger zudem E-Mails versenden, die scheinbar vom Unternehmen stammen – eine typische Grundlage für CEO Fraud und Phishing.

**Domain**

- Die Domain ist auf das Unternehmen registriert – nicht auf eine Agentur oder einen Mitarbeiter persönlich.
- Das Konto beim Domain-Registrar ist mit Mehr-Faktor-Authentifizierung (MFA) geschützt; die Zugangsdaten liegen im Passwortmanager des Unternehmens.
- Die automatische Verlängerung ist aktiviert, die Zahlungsdaten sind aktuell und als Kontaktadresse ist eine regelmäßig gelesene Firmenadresse hinterlegt.
- Die Transfersperre (Domain-Lock) ist aktiviert.
- DNSSEC und ein CAA-Eintrag sind eingerichtet.
- Änderungen an den DNS-Einstellungen erfolgen nur durch die verantwortlichen Personen.

**E-Mail**

- Für jede Domain, die E-Mails versendet, sind SPF, DKIM und DMARC eingerichtet. DMARC wird schrittweise bis „reject“ verschärft; die DMARC-Berichte werden regelmäßig ausgewertet.
- MTA-STS und TLS-RPT sind eingerichtet, damit E-Mails an das Unternehmen nur verschlüsselt zugestellt werden.
- Domains, die nicht für E-Mail genutzt werden (z. B. zusätzlich registrierte Schreibvarianten), sind so eingestellt, dass in ihrem Namen keine E-Mails versendet werden können.

Die technische Umsetzung beschreiben die Leitfäden [Domain Security](../../domain_security/domain_sec.md) und [Email Security](../../domain_security/email_sec.md) (englisch).

## 4 Benutzerrechte und Passwortsicherheit

Häufig verschaffen sich Kriminelle aufgrund schwacher oder mehrfach verwendeter Passwörter Zugang. Die folgende Checkliste unterstützt beim Absichern von Benutzerkonten:

- lange Passwörter verwenden: mindestens 12, besser 16 Zeichen oder eine Passphrase aus mehreren Wörtern. Länge ist wichtiger als Sonderzeichen; ein regelmäßiger Wechsel ist nur bei Verdacht auf Missbrauch nötig.
- für jedes Benutzerkonto ein anderes Passwort verwenden
- jede Person erhält ein eigenes Benutzerkonto; geteilte Konten (z. B. ein gemeinsames Konto „admin“) sind nicht zulässig
- Mehr-Faktor-Authentifizierung (MFA) ist für alle Konten mit Administrator- oder Redaktionsrechten verpflichtend
- nur die minimal notwendigen Benutzerrechte vergeben (z. B. Redakteur statt Administrator)
- Liste der Benutzerkonten regelmäßig kontrollieren, Benutzerrechte ggf. anpassen und nicht mehr benötigte Benutzerkonten löschen
- Passwörter ausschließlich im Passwortmanager des Unternehmens verwalten

### 4.1 Absicherung der Anmeldung

- Die Anzahl fehlgeschlagener Anmeldeversuche ist begrenzt.
- Der Administrationsbereich ist – wenn möglich – nur von bestimmten IP-Adressen oder über das VPN des Unternehmens erreichbar.
- Standard-Benutzernamen wie „admin“ werden nicht verwendet.
- Nicht benötigte Schnittstellen und Funktionen sind deaktiviert (z. B. XML-RPC bei WordPress).

## 5 Datensicherung

Datensicherungen sind ein wesentlicher Bestandteil, um bei möglichen Vorfällen den Schaden möglichst gering zu halten. Die folgenden Punkte sind für die Datensicherung wichtig:

- Datensicherungen werden automatisiert durchgeführt und umfassen Dateien und Datenbank.
- Die Häufigkeit kann je Webprojekt variieren. Empfohlen wird eine tägliche Datensicherung in der Nacht.
- Datensicherungen werden mindestens 30 Tage aufbewahrt, da Angriffe oft erst spät bemerkt werden.
- Datensicherungen sind mehrfach vorhanden: beim Hoster und zusätzlich mindestens eine Kopie unabhängig vom Hoster, mit eigenen Zugangsdaten.
- Automatisierte Datensicherungen werden überwacht (Logfiles, Fehlermeldungen).
- Die Wiederherstellung wird regelmäßig getestet, mindestens alle sechs Monate (z. B. im Testsystem). Eine Datensicherung, die nie zurückgespielt wurde, bietet keine verlässliche Sicherheit.
- Vor jedem Update wird eine Datensicherung erstellt.

## 6 Anzahl und Qualität der installierten Themes und Plug-ins

Plug-ins sind das größte Sicherheitsrisiko bei CMS-Websites. Personen, die mit CMS-Websites wenig Erfahrung haben, sind oftmals mit den unzähligen Plug-ins und Themes überfordert, die zur Auswahl stehen. Die folgende Checkliste unterstützt bei der Auswahl und Qualitätsprüfung:

- In erster Linie sollte die benötigte Funktionalität gegeben sein.
- Beschreibungen liefern in der Regel Informationen über den Funktionsumfang.
- Ist eine Dokumentation vorhanden und wie detailliert ist diese?
- Wird Support angeboten?
- So wenig wie möglich, so viel wie unbedingt notwendig installieren; nicht Benötigtes deaktivieren und löschen.
- Plug-ins und Themes nur aus offiziellen Quellen beziehen (offizielles Verzeichnis des CMS oder Webseite des Herstellers).
- Niemals „nulled“ oder gecrackte Versionen kostenpflichtiger Plug-ins und Themes installieren – diese enthalten sehr häufig Schadcode.
- Datum des letzten Updates und Kompatibilität mit der aktuellen CMS-Version prüfen. Plug-ins, die seit längerer Zeit nicht aktualisiert wurden, sind zu meiden.
- Plug-ins zuvor in einem Testsystem ausprobieren (falls möglich) und Lizenzbestimmungen beachten.

### 6.1 Woran erkenne ich ein vertrauenswürdiges Plug-in?

- Die Gesamtbewertung ist gut und beruht auf vielen, aktuellen Bewertungen.
- Das Plug-in hat viele aktive Installationen.
- Der Entwickler reagiert auf Kritik und Fehlermeldungen.
- Hinter der Entwicklung steht ein Unternehmen oder ein Entwickler mit weiteren gut bewerteten Plug-ins oder Themes.
- Die Installation führt nicht zu spürbar längeren Ladezeiten der Webseite.

### 6.2 Bezahlte Plug-ins

- Bezahlte Plug-ins und Themes können in der Regel nicht ausprobiert werden, daher sind die zuvor genannten Punkte gründlich zu prüfen.
- Oftmals sind (nur) 12 Monate Updates und Support inkludiert. Lizenzen sind rechtzeitig zu verlängern, da abgelaufene Lizenzen in der Regel keine Updates mehr erhalten.
- Anbieter sind grundsätzlich verpflichtet, nach dem aktuellen Stand der Technik zu arbeiten und eine funktionierende Software bereitzustellen.
- Werden Plug-ins und Themes bei IT-Unternehmen oder Agenturen in Auftrag gegeben, sollte genauso darauf geachtet werden, dass eine regelmäßige Wartung möglich ist.

## 7 Regelmäßige Updates

In der Regel werden CMS-Websites gehackt, weil sie schlecht oder gar nicht gewartet werden. Dabei ist zwischen Sicherheitsupdates und Funktionsupdates zu unterscheiden.

**Sicherheitsupdates**

- Sicherheitsupdates werden so rasch wie möglich eingespielt, bei kritischen Sicherheitslücken noch am selben Tag.
- Die automatische Installation von Sicherheitsupdates für den CMS-Kern bleibt aktiviert.

**Auf neue Updates prüfen**

Offene Updates sollten täglich bemerkt werden. Damit nicht jeden Tag manuell nachgesehen werden muss, sind Benachrichtigungen einzurichten (z. B. durch das CMS, den Hoster oder einen externen Dienst). Dabei ist zu beachten:

- Nicht alle Plug-ins und Themes können über das Backend des CMS aktualisiert werden (einige Entwickler bieten Updates z. B. nur über ihre Webseite oder über GitHub an).
- Plug-ins und Themes, deren Lizenz abgelaufen ist, erhalten in der Regel keine Updates und oftmals auch keine Hinweise auf Updates.
- Plug-ins und Themes erhalten nur Updates, solange sie vom Entwickler gewartet werden. Daher sind sie regelmäßig nach den Kriterien aus [Abschnitt 6](#6-anzahl-und-qualität-der-installierten-themes-und-plug-ins) zu prüfen – nicht nur vor der Installation.
- Auch PHP-Version und Datenbank müssen aktuell gehalten werden. Ein Wechsel auf eine neue PHP-Version ist vorab im Testsystem zu prüfen.

**Funktionsupdates**

Funktionsupdates sollten nicht automatisch installiert werden: Verursacht ein Update einen Fehler, wird dieser bei automatischen Updates meist erst nach längerer Zeit bemerkt. Vor Funktionsupdates ist Folgendes zu beachten:

- Änderungsverlauf prüfen (was ändert sich mit dem Update?)
- Kompatibilitätshinweise prüfen
- Updates zuvor in einem Testsystem durchführen (falls möglich)
- vor dem Update eine Datensicherung erstellen
- Updates einzeln durchführen und die Funktion der Webseite sofort prüfen
- Updates zu einer Zeit durchführen, zu der nur wenige Besucher die Webseite nutzen
- Webseite im Gast- bzw. privaten Modus des Browsers überprüfen (Caching)
- Bei größeren Funktionsupdates kann es sinnvoll sein, einige Tage zu warten, da inzwischen mögliche Fehler bekannt und eventuell bereits behoben werden.

## 8 Überwachung

Regelmäßige Scans auf Malware und Dateiänderungen helfen, kompromittierte Webseiten rasch zu erkennen und zu handeln. Werden diese Leistungen nicht vom Hosting-Provider erbracht, können folgende Maßnahmen gesetzt werden:

- serverseitige Skripte (falls möglich)
- externe Scan-Dienste
- Security-Plug-ins für das CMS

> **Achtung:** Security-Plug-ins funktionieren nur, solange die CMS-Website technisch „läuft“. Sie sollten daher mit einem externen Dienst kombiniert werden.

Zusätzlich gilt:

- Ein externer Dienst überwacht die Erreichbarkeit der Webseite (Uptime-Monitoring) und warnt rechtzeitig vor dem Ablauf des TLS-Zertifikats.
- Alle Warnmeldungen gehen an eine Firmenadresse, die regelmäßig gelesen wird.

## 9 Notfallplan bei einem Angriff

**Kontakte im Notfall**

| Funktion | Name / Firma | Telefon | E-Mail / Kundennummer |
|---|---|---|---|
| Zuständig für die Webseite | [Name] | [Telefon] | [E-Mail] |
| Agentur / IT-Dienstleister | [Firma] | [Telefon] | [E-Mail] |
| Hosting-Provider (Support) | [Firma] | [Telefon] | [Kundennummer] |
| Domain-Registrar | [Firma] | [Telefon] | [Kundennummer] |
| Datenschutz-Aufsichtsbehörde | [Behörde] | [Telefon] | [E-Mail / Webformular] |

**Vorgehen**

Wurde die Webseite gehackt oder besteht ein entsprechender Verdacht, ist in folgender Reihenfolge vorzugehen:

1. Die IT-Verantwortlichen und die für die Webseite zuständige Person informieren (Kontaktdaten siehe oben sowie [Informationssicherheits-Richtlinie, „Wichtige Kontakte“](it_sec_policy.md#wichtige-kontakte)).
2. Die Webseite offline nehmen oder in den Wartungsmodus versetzen.
3. Den Hosting-Provider informieren.
4. Logfiles sichern, bevor Änderungen vorgenommen werden.
5. Die Ursache ermitteln und beheben (z. B. Sicherheitslücke in einem Plug-in, kompromittiertes Benutzerkonto).
6. Eine saubere Datensicherung aus der Zeit vor dem Angriff einspielen.
7. Alle Passwörter ändern: CMS, Hosting, Datenbank, SFTP/SSH und Domain-Registrar. MFA-Einstellungen prüfen.
8. Alle Updates einspielen und unbekannte Benutzerkonten, Plug-ins und Dateien entfernen.
9. Prüfen, ob personenbezogene Daten betroffen sind (z. B. Kontaktformulare, Kundenkonten im Onlineshop). In diesem Fall ist die Datenschutzverletzung binnen 72 Stunden an die zuständige Datenschutz-Aufsichtsbehörde zu melden; gegebenenfalls sind auch die Betroffenen zu informieren.
10. Die Webseite nach der Wiederinbetriebnahme verstärkt überwachen und den Vorfall dokumentieren.
