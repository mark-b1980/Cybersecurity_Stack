# Schwachstellen- und Patchmanagement

| Angabe | Wert |
|---|---|
| Version | [1.0] |
| Gültig ab | [TT.MM.JJJJ] |
| Freigegeben durch | [Name, Geschäftsführung] |
| Nächste Überprüfung | [TT.MM.JJJJ] |

*(Funktions-)Bezeichnungen, die in der männlichen Form genannt werden, beziehen sich auf weibliche und männliche Personen gleichermaßen.*

Dieses Dokument ergänzt die [Informationssicherheits-Richtlinie, Abschnitte 4.3 und 16.5](it_sec_policy.md#43-updates) und richtet sich an die IT-Verantwortlichen. Es legt fest, wie Sicherheitslücken erkannt, bewertet und innerhalb welcher Fristen behoben werden. Die meisten erfolgreichen Angriffe nutzen Sicherheitslücken, für die längst ein Update verfügbar war.

---

## Inhalt

1. [Geltungsbereich](#1-geltungsbereich)
2. [Informationsquellen](#2-informationsquellen)
3. [Schwachstellenscans](#3-schwachstellenscans)
4. [Bewertung und Fristen](#4-bewertung-und-fristen)
5. [Einspielen von Updates](#5-einspielen-von-updates)
6. [Wenn kein Update verfügbar ist](#6-wenn-kein-update-verfügbar-ist)
7. [Veraltete Systeme](#7-veraltete-systeme)
8. [Dokumentation und Verantwortlichkeiten](#8-dokumentation-und-verantwortlichkeiten)

---

## 1 Geltungsbereich

Dieses Dokument gilt für alle Geräte, Programme und Dienste im [Inventar der Geräte und Software](asset_inventory.md), insbesondere:

- Betriebssysteme von Computern, Notebooks, Servern, Smartphones und Tablets
- Anwendungsprogramme, Browser und Browser-Erweiterungen
- Firmware von Netzwerkgeräten (Router, Firewall, Switches, WLAN-Zugangspunkte), Speichersystemen (NAS), Druckern, Telefonanlagen und Kameras
- Virtualisierung und Server-Dienste
- Webseite und CMS (ergänzend gilt [Schutz des eigenen Internetauftritts, Abschnitt 7](web_sec_checklist.md#7-regelmäßige-updates))
- Konfiguration von Cloud-Diensten (z. B. unsichere Freigaben, deaktivierte MFA)

## 2 Informationsquellen

Die IT-Verantwortlichen verfolgen laufend:

- Sicherheitsmitteilungen und Update-Benachrichtigungen der Hersteller aller eingesetzten Produkte (Newsletter oder RSS abonnieren)
- Warnungen der nationalen Stellen: in Österreich CERT.at, in Deutschland das BSI (Warn- und Informationsdienst)
- Kataloge aktiv ausgenutzter Schwachstellen (z. B. CISA Known Exploited Vulnerabilities)
- Ergebnisse der eigenen Schwachstellenscans ([Abschnitt 3](#3-schwachstellenscans))

## 3 Schwachstellenscans

| Scan | Umfang | Häufigkeit |
|---|---|---|
| Interner Scan | alle Geräte im Firmennetzwerk, möglichst mit Anmeldung (authentifiziert), damit auch installierte Software geprüft wird | mindestens monatlich |
| Externer Scan | alle aus dem Internet erreichbaren Adressen und Dienste (z. B. Firewall, VPN, Webseite, Mailserver) | mindestens vierteljährlich |
| Anlassbezogener Scan | betroffene Systeme | nach größeren Änderungen, nach Inbetriebnahme neuer Systeme und bei aktuellen Warnungen |

- Scans werden mit einem dafür vorgesehenen Werkzeug durchgeführt (z. B. Greenbone/OpenVAS) und so geplant, dass der Betrieb nicht gestört wird.
- Die Ergebnisse werden von den IT-Verantwortlichen zeitnah ausgewertet.
- Fehlalarme werden geprüft, begründet dokumentiert und im Werkzeug als solche markiert, damit sie nicht wiederholt bewertet werden müssen.
- Gefundene unbekannte Geräte oder Dienste werden mit dem Inventar abgeglichen (siehe [Inventar der Geräte und Software, Abschnitt 6](asset_inventory.md#6-abgleich-und-überprüfung)).

## 4 Bewertung und Fristen

Die Dringlichkeit richtet sich nach dem Schweregrad der Schwachstelle (CVSS-Wert des Herstellers bzw. des Scanners) und danach, ob sie bereits aktiv ausgenutzt wird oder das System aus dem Internet erreichbar ist.

| Priorität | Kriterium | Frist bis zur Behebung |
|---|---|---|
| Notfall | Schwachstelle wird aktiv ausgenutzt **und** das System ist aus dem Internet erreichbar | sofort, spätestens innerhalb von 48 Stunden |
| Kritisch | CVSS 9,0–10,0 oder aktiv ausgenutzt | 7 Tage |
| Hoch | CVSS 7,0–8,9 | 14 Tage |
| Mittel | CVSS 4,0–6,9 | 30 Tage |
| Niedrig | CVSS unter 4,0 | im nächsten regulären Wartungsfenster |

- Systeme, die aus dem Internet erreichbar sind oder besonders schützenswerte Daten verarbeiten, werden innerhalb derselben Priorität zuerst behandelt.
- Kann eine Frist nicht eingehalten werden, gilt [Abschnitt 6](#6-wenn-kein-update-verfügbar-ist).

## 5 Einspielen von Updates

- **Arbeitsplätze und Notebooks:** Updates für Betriebssystem, Browser und Standardprogramme werden automatisch verteilt und installiert. Ein für Updates nötiger Neustart erfolgt spätestens nach 7 Tagen – erst dann sind die Updates wirksam. Die Sicherheitsüberwachung meldet automatisch Windows-Geräte, deren neuestes Update älter als 30 Tage ist oder deren Neustart länger als 7 Tage aussteht. Die IT-Verantwortlichen prüfen zusätzlich mindestens monatlich, ob alle Geräte aktuell sind.
- **Server und Netzwerkgeräte:** Updates werden in einem festgelegten Wartungsfenster eingespielt ([z. B. jeden zweiten Mittwoch im Monat ab 18:00 Uhr]). Notfall- und kritische Updates werden außerhalb des Wartungsfensters eingespielt.
- Vor Updates von Servern und Netzwerkgeräten wird eine Sicherung bzw. ein Snapshot erstellt und die Konfiguration exportiert.
- Wo möglich, wird ein Update zuerst auf einem einzelnen Gerät bzw. einem Testsystem eingespielt, bevor es auf alle Geräte verteilt wird.
- Nach dem Update wird die Funktion geprüft. Bei Problemen wird auf den vorherigen Stand zurückgekehrt und die Schwachstelle nach [Abschnitt 6](#6-wenn-kein-update-verfügbar-ist) abgesichert.
- Nach dem Einspielen wird durch einen erneuten Scan bestätigt, dass die Schwachstelle behoben ist.

## 6 Wenn kein Update verfügbar ist

Steht kein Update zur Verfügung oder kann es nicht fristgerecht eingespielt werden, wird das Risiko durch vorübergehende Maßnahmen verringert, z. B.:

- betroffene Funktion oder Dienst deaktivieren
- Zugriff über die Firewall auf bestimmte Adressen beschränken oder aus dem Internet ganz sperren
- System in ein getrenntes Netzwerksegment verschieben
- vom Hersteller empfohlene Konfigurationsänderungen umsetzen
- Überwachung des Systems verstärken

Ist auch das nicht möglich, entscheidet die Geschäftsführung schriftlich über die Annahme des Risikos. Die Entscheidung ist befristet (höchstens [3] Monate) und wird bei Ablauf neu bewertet.

| Schwachstelle / System | Vorübergehende Maßnahme | Risiko akzeptiert durch | Datum | Befristet bis |
|---|---|---|---|---|
| | | | | |

## 7 Veraltete Systeme

Geräte und Software, für die der Hersteller keine Sicherheitsupdates mehr bereitstellt, dürfen nicht mehr eingesetzt werden (siehe [Informationssicherheits-Richtlinie, Abschnitt 4.3](it_sec_policy.md#43-updates)). Ihr Ersatz wird anhand der Angabe „Support bzw. Updates bis“ im Inventar rechtzeitig geplant.

Ist ein Weiterbetrieb unvermeidbar (z. B. Steuerung einer Maschine, die nur mit einem alten Betriebssystem funktioniert), gilt:

- Das System wird in einem eigenen Netzwerksegment betrieben, ohne Internetzugang und mit Verbindungen nur zu den unbedingt benötigten Systemen.
- Es wird nicht für E-Mail, Internet oder den Austausch von Dateien über Wechseldatenträger verwendet.
- Die Ausnahme wird von der Geschäftsführung schriftlich genehmigt, mit einem Plan für den Ersatz.

## 8 Dokumentation und Verantwortlichkeiten

**Update-Protokoll**

| Datum | System / Gerät | Update bzw. Schwachstelle | Priorität | Durchgeführt von | Ergebnis |
|---|---|---|---|---|---|
| | | | | | ☐ erfolgreich ☐ zurückgesetzt |
| | | | | | ☐ erfolgreich ☐ zurückgesetzt |

---

| Aufgabe | Verantwortlich | Vertretung |
|---|---|---|
| Verfolgen der Informationsquellen | [Name] | [Name] |
| Durchführung und Auswertung der Scans | [Name] | [Name] |
| Einspielen von Updates | [Name] | [Name] |
| Risikoakzeptanz | [Name, Geschäftsführung] | – |

Dieses Dokument wird mindestens einmal jährlich überprüft und angepasst.
