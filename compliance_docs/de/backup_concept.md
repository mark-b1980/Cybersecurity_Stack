# Datensicherungskonzept

| Angabe | Wert |
|---|---|
| Version | [1.0] |
| Gültig ab | [TT.MM.JJJJ] |
| Freigegeben durch | [Name, Geschäftsführung] |
| Nächste Überprüfung | [TT.MM.JJJJ] |

*(Funktions-)Bezeichnungen, die in der männlichen Form genannt werden, beziehen sich auf weibliche und männliche Personen gleichermaßen.*

Dieses Konzept ergänzt die [Informationssicherheits-Richtlinie, Abschnitt 13](it_sec_policy.md#13-datenspeicherungdatensicherung) und richtet sich an die IT-Verantwortlichen. Es legt fest, welche Daten wie oft, wohin und wie lange gesichert werden und wie die Wiederherstellung geprüft wird. Die Anforderungen an Wiederherstellungszeit und tolerierbaren Datenverlust ergeben sich aus dem [Notfallplan, Abschnitt 5.1](emergency_plan.md#51-systeme-und-anwendungen).

---

## Inhalt

1. [Grundsatz: die 3-2-1-1-0-Regel](#1-grundsatz-die-3-2-1-1-0-regel)
2. [Zu sichernde Systeme und Daten](#2-zu-sichernde-systeme-und-daten)
3. [Sicherungsziele](#3-sicherungsziele)
4. [Aufbewahrung und Rotation](#4-aufbewahrung-und-rotation)
5. [Schutz der Datensicherung](#5-schutz-der-datensicherung)
6. [Überwachung](#6-überwachung)
7. [Wiederherstellungstests](#7-wiederherstellungstests)
8. [Verantwortlichkeiten und Überprüfung](#8-verantwortlichkeiten-und-überprüfung)

---

## 1 Grundsatz: die 3-2-1-1-0-Regel

| Ziffer | Anforderung | Zweck |
|---|---|---|
| **3** | Drei Kopien der Daten: die Originaldaten und zwei Sicherungen | Fällt eine Kopie aus, sind noch zwei vorhanden. |
| **2** | Auf zwei unterschiedlichen Speichermedien bzw. Systemen | Ein Fehler eines Systems oder Medientyps betrifft nicht alle Kopien. |
| **1** | Eine Kopie an einem anderen Standort | Schutz bei Brand, Wasserschaden oder Diebstahl am Hauptstandort. |
| **1** | Eine Kopie offline oder unveränderbar | Angreifer mit Zugriff auf das Netzwerk können diese Kopie weder verschlüsseln noch löschen. |
| **0** | Null Fehler: Sicherungen werden überwacht und die Wiederherstellung wird getestet | Nur eine geprüfte Sicherung bietet verlässliche Sicherheit. |

**Unveränderbar** bedeutet, dass gesicherte Daten für einen festgelegten Zeitraum technisch nicht gelöscht oder überschrieben werden können – auch nicht mit Administratorrechten (z. B. Objektspeicher mit Löschschutz, schreibgeschützte Snapshots mit Sperrfrist). **Offline** bedeutet, dass der Datenträger außerhalb des Sicherungsvorgangs physisch vom Netzwerk und vom Strom getrennt ist (z. B. rotierende externe Festplatten).

## 2 Zu sichernde Systeme und Daten

*Alle Systeme aus dem Notfallplan, Abschnitt 5.1, erfassen. Die Sicherungshäufigkeit muss zum dort festgelegten maximal tolerierbaren Datenverlust passen.*

| System / Daten | Speicherort | Art der Sicherung | Häufigkeit | Maximal tolerierbarer Datenverlust | Verantwortlich |
|---|---|---|---|---|---|
| *Beispiel:* Dateiablage | Netzlaufwerk / Firmen-Cloud | Snapshot und Dateisicherung | täglich, 22:00 Uhr | 1 Tag | [Name] |
| *Beispiel:* Auftragsverwaltung / Warenwirtschaft | Server [Name] | Datenbanksicherung und Systemabbild | täglich | 1 Tag | [Name] |
| *Beispiel:* E-Mail | Cloud-Dienst | Sicherung über Drittanbieter-Werkzeug | täglich | 1 Tag | [Name] |
| *Beispiel:* Webseite | Hosting-Provider | Dateien und Datenbank | täglich | 1 Woche | [Name / Agentur] |
| *Beispiel:* Konfiguration von Firewall, Switches, WLAN | Netzwerkgeräte | Konfigurationsexport | nach jeder Änderung, mindestens monatlich | letzte Änderung | [Name] |
| [System] | [Ort] | [Art] | [Häufigkeit] | [Zeit] | [Name] |

**Hinweise**

- Auch Cloud-Dienste (z. B. E-Mail, Dateiablage in der Cloud) müssen gesichert werden. Der Anbieter schützt in der Regel nur vor dem Ausfall seiner eigenen Systeme, nicht vor versehentlichem Löschen, Verschlüsselung durch Schadsoftware oder einem gekaperten Konto.
- Lokal auf Notebooks gespeicherte Daten werden nur gesichert, wenn das Gerät in die zentrale Sicherung eingebunden ist (siehe Informationssicherheits-Richtlinie, Abschnitt 13).
- Für Datenbanken ist ein Verfahren zu verwenden, das konsistente Sicherungen erzeugt (z. B. Datenbank-Export oder anwendungskonsistenter Snapshot); das bloße Kopieren von Datenbankdateien im laufenden Betrieb reicht nicht aus.

## 3 Sicherungsziele

*Hier die tatsächlich eingesetzten Kopien eintragen. Mindestens eine Zeile muss „anderer Standort“ und mindestens eine Zeile „offline“ oder „unveränderbar“ erfüllen.*

| Kopie | Speicherort / Medium | Standort | Offline oder unveränderbar? | Verschlüsselt? | Eigene Zugangsdaten? |
|---|---|---|---|---|---|
| Original | Server / Netzlaufwerk / Cloud-Dienst | Hauptstandort | – | – | – |
| Sicherung 1 | *Beispiel:* Speichersystem (NAS) mit Snapshots | Hauptstandort, getrennter Raum | ☐ offline ☐ unveränderbar ☐ nein | ☐ ja ☐ nein | ☐ ja ☐ nein |
| Sicherung 2 | *Beispiel:* Cloud-Speicher mit Löschschutz | Rechenzentrum in der EU | ☐ offline ☐ unveränderbar ☐ nein | ☐ ja ☐ nein | ☐ ja ☐ nein |
| Sicherung 3 (optional) | *Beispiel:* rotierende externe Festplatten | Tresor / Bankschließfach | ☐ offline ☐ unveränderbar ☐ nein | ☐ ja ☐ nein | ☐ ja ☐ nein |

## 4 Aufbewahrung und Rotation

Angriffe werden oft erst Wochen später bemerkt. Es müssen daher auch ältere Stände verfügbar sein. Empfohlen wird eine gestaffelte Aufbewahrung:

| Stufe | Anzahl aufbewahrter Stände | Ergibt einen Zeitraum von |
|---|---|---|
| Tägliche Sicherung | [14] | 2 Wochen |
| Wöchentliche Sicherung | [8] | 2 Monate |
| Monatliche Sicherung | [12] | 1 Jahr |

- Die Werte sind an den eigenen Bedarf anzupassen. Die unveränderbare Kopie muss mindestens [30] Tage zurückreichen.
- Für rotierende Offline-Datenträger gilt: Es ist immer mindestens ein Datenträger außer Haus bzw. vom Netzwerk getrennt. Der Wechsel erfolgt [wöchentlich] durch [Name].
- Gesetzliche Aufbewahrungsfristen werden durch die Archivierung (siehe Informationssicherheits-Richtlinie, Abschnitt 14) erfüllt, nicht durch die Datensicherung. Bei Löschanfragen nach der DSGVO dürfen Daten in Sicherungen bis zum regulären Ablauf verbleiben, sofern sie bei einer Wiederherstellung erneut gelöscht werden.

## 5 Schutz der Datensicherung

Angreifer versuchen gezielt, Datensicherungen zu löschen oder zu verschlüsseln, bevor sie die Originaldaten angreifen. Daher gilt:

- Sicherungssysteme sind nicht Mitglied der Windows-Domäne bzw. des zentralen Verzeichnisdienstes und verwenden eigene Zugangsdaten, die nirgends sonst verwendet werden.
- Der Zugriff auf die Verwaltung der Sicherung ist auf die IT-Verantwortlichen beschränkt und mit Mehr-Faktor-Authentifizierung geschützt.
- Die Sicherungssoftware greift mit einem eigenen technischen Konto mit minimalen Rechten zu (siehe [Zugriffs- und Berechtigungsmanagement, Abschnitt 7](iam_checklist.md#7-technische-konten-dienstkonten)).
- Das Sicherungsziel ist aus dem normalen Netzwerk nicht als Netzlaufwerk erreichbar.
- Sicherungen außerhalb des Unternehmens sind verschlüsselt. Der Schlüssel wird im Passwortmanager und zusätzlich im Notfallumschlag hinterlegt (siehe [Notfallplan, Abschnitt 5.4](emergency_plan.md#54-passwörter-und-token)) – ohne Schlüssel ist die Sicherung wertlos.
- Löschungen oder Änderungen der Aufbewahrungsfristen erfordern eine bewusste Handlung der IT-Verantwortlichen und werden protokolliert.

## 6 Überwachung

- Jeder Sicherungsvorgang meldet sein Ergebnis automatisch. Fehlgeschlagene oder ausgebliebene Sicherungen lösen einen Alarm bei den IT-Verantwortlichen aus.
- Ein ausgebliebener Bericht wird wie ein Fehler behandelt.
- Fehlgeschlagene Sicherungen werden spätestens am nächsten Arbeitstag behoben und nachgeholt.
- Die IT-Verantwortlichen prüfen mindestens monatlich, ob alle Systeme aus [Abschnitt 2](#2-zu-sichernde-systeme-und-daten) erfasst sind und ob der belegte Speicherplatz ausreicht.

## 7 Wiederherstellungstests

Mindestens alle sechs Monate wird die Wiederherstellung getestet. Die Tests wechseln zwischen den Systemen und Sicherungszielen, sodass innerhalb eines Jahres jedes System und jede Kopie aus [Abschnitt 3](#3-sicherungsziele) mindestens einmal geprüft wird.

| Testart | Inhalt | Häufigkeit |
|---|---|---|
| Einzelne Dateien | Stichprobe einzelner Dateien und E-Mails wiederherstellen und öffnen | vierteljährlich |
| Vollständiges System | ein kritisches System vollständig in einer Testumgebung wiederherstellen und Funktion prüfen; benötigte Zeit messen | mindestens alle sechs Monate |
| Offline- bzw. unveränderbare Kopie | Wiederherstellung aus der Kopie, die bei einem Hackerangriff verwendet würde | mindestens jährlich |

Gemessene Wiederherstellungszeiten werden mit den Vorgaben im Notfallplan verglichen. Werden diese nicht eingehalten, ist das Konzept anzupassen.

Die technischen Schritte der Wiederherstellung (Daten und vollständige Systeme für Windows, macOS und Linux) beschreibt die Anleitung [UrBackup restore procedures](../../true_nas/urbackup_restore.md) (Englisch).

**Testprotokoll**

| Datum | System / Daten | Sicherungsziel | Testart | Dauer | Ergebnis | Geprüft durch |
|---|---|---|---|---|---|---|
| | | | | | ☐ erfolgreich ☐ fehlgeschlagen | |
| | | | | | ☐ erfolgreich ☐ fehlgeschlagen | |
| | | | | | ☐ erfolgreich ☐ fehlgeschlagen | |

## 8 Verantwortlichkeiten und Überprüfung

| Aufgabe | Verantwortlich | Vertretung |
|---|---|---|
| Betrieb und Überwachung der Datensicherung | [Name] | [Name] |
| Wechsel der Offline-Datenträger | [Name] | [Name] |
| Wiederherstellungstests | [Name] | [Name] |
| Freigabe dieses Konzepts | [Name, Geschäftsführung] | – |

Dieses Konzept wird mindestens einmal jährlich sowie nach jeder wesentlichen Änderung der IT-Systeme überprüft und angepasst.
