# Inventar der Geräte und Software

| Angabe | Wert |
|---|---|
| Version | [1.0] |
| Stand | [TT.MM.JJJJ] |
| Geführt von | [Name, IT-Verantwortliche] |
| Nächste Überprüfung | [TT.MM.JJJJ] |

*(Funktions-)Bezeichnungen, die in der männlichen Form genannt werden, beziehen sich auf weibliche und männliche Personen gleichermaßen.*

Dieses Inventar ergänzt die [Informationssicherheits-Richtlinie, Abschnitte 3 und 4](it_sec_policy.md#3-hardware) und richtet sich an die IT-Verantwortlichen. Nur was bekannt ist, kann geschützt werden: Geräte und Programme, von denen niemand weiß, werden nicht aktualisiert, nicht gesichert und nicht überwacht.

*Die Tabellen können auch in einer Tabellenkalkulation oder einem Inventarisierungswerkzeug geführt werden. Entscheidend ist, dass die hier genannten Angaben erfasst sind.*

---

## Inhalt

1. [Grundsätze](#1-grundsätze)
2. [Hardware](#2-hardware)
3. [Software](#3-software)
4. [Online-Dienste und Verträge](#4-online-dienste-und-verträge)
5. [Lebenszyklus eines Geräts](#5-lebenszyklus-eines-geräts)
6. [Abgleich und Überprüfung](#6-abgleich-und-überprüfung)

---

## 1 Grundsätze

- Das Inventar wird ausschließlich von den IT-Verantwortlichen geführt.
- Jedes Gerät wird vor der Inbetriebnahme erfasst. Geräte, die nicht im Inventar stehen, dürfen nicht am Netzwerk betrieben werden (siehe Informationssicherheits-Richtlinie, Abschnitt 3).
- Jede Software und jeder Online-Dienst wird vor der Nutzung erfasst und freigegeben (siehe Informationssicherheits-Richtlinie, Abschnitt 4).
- Übergaben, Standortwechsel, Rückgaben und Aussonderungen werden mit Datum dokumentiert.
- Das Inventar ist vertraulich, vor unberechtigtem Zugriff geschützt und in die Datensicherung einbezogen. Eine aktuelle Kopie liegt dem Notfallplan bei (siehe [Notfallplan, Abschnitt 5.2](emergency_plan.md#52-dokumente)).

## 2 Hardware

Zu erfassen sind alle Geräte mit Netzwerkanschluss oder Datenspeicher: Computer, Notebooks, Server, Smartphones, Tablets, Drucker und Multifunktionsgeräte, Router, Firewalls, Switches, WLAN-Zugangspunkte, Speichersysteme (NAS), Telefonanlagen, Kameras, Kassensysteme, vernetzte Maschinen sowie externe Datenträger für die Datensicherung.

| Inventarnr. | Gerätetyp | Hersteller / Modell | Seriennummer | Gerätename | MAC-Adresse | Standort | Benutzer / verantwortlich | Betriebssystem / Firmware | Verschlüsselt | Gekauft am | Support bzw. Updates bis | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| *Beispiel:* IT-001 | Notebook | [Hersteller, Modell] | [Nr.] | NB-MUSTER | [MAC] | Büro / mobil | [Name] | Windows 11 | ja | [Datum] | [Datum] | in Betrieb |
| *Beispiel:* IT-002 | Firewall | [Hersteller, Modell] | [Nr.] | FW-01 | [MAC] | Serverraum | IT-Verantwortliche | [Version] | – | [Datum] | [Datum] | in Betrieb |
| [Nr.] | | | | | | | | | ☐ ja ☐ nein | | | |

**Status:** in Betrieb, Lager/Reserve, in Reparatur, ausgesondert (mit Datum und Nachweis der Löschung).

**Ausgegebene Schlüssel, Zutrittskarten und Sicherheitstoken**

| Art | Kennung / Nummer | Ausgegeben an | Ausgegeben am | Zurückgegeben am |
|---|---|---|---|---|
| | | | | |

## 3 Software

Zu erfassen sind alle Programme, die über die Bestandteile des Betriebssystems hinaus installiert oder genutzt werden, einschließlich Browser-Erweiterungen und Apps auf Smartphones.

| Software | Hersteller | Version | Zweck | Lizenzart / Anzahl | Lizenz gültig bis | Installiert auf / genutzt von | Herstellersupport bis | Freigegeben am / durch |
|---|---|---|---|---|---|---|---|---|
| *Beispiel:* Office-Paket | [Hersteller] | [Version] | Büroanwendungen | Abonnement / 10 | [Datum] | alle Arbeitsplätze | laufend | [Datum, Name] |
| [Software] | | | | | | | | |

**Herstellersupport bis:** Datum, ab dem keine Sicherheitsupdates mehr bereitgestellt werden. Software nach diesem Datum darf nicht mehr eingesetzt werden (siehe [Schwachstellen- und Patchmanagement](patch_management.md)).

## 4 Online-Dienste und Verträge

Zu erfassen sind alle externen Dienste, in denen Unternehmensdaten verarbeitet werden oder die für den Betrieb notwendig sind (z. B. E-Mail, Cloud-Speicher, Buchhaltung, Domain, Hosting, Online-Banking, Branchenportale).

| Dienst | Anbieter | Zweck | Administratorkonto | MFA aktiv | Auftragsverarbeitungsvertrag | Datenstandort | Vertragsende / Kündigungsfrist | Verantwortlich |
|---|---|---|---|---|---|---|---|---|
| *Beispiel:* E-Mail und Kalender | [Anbieter] | Kommunikation | [Konto] | ja | ja | EU | [Datum] | [Name] |
| [Dienst] | | | | ☐ ja ☐ nein | ☐ ja ☐ nein ☐ nicht nötig | | | |

## 5 Lebenszyklus eines Geräts

1. **Beschaffung:** ausschließlich durch die IT-Verantwortlichen nach Freigabe durch den Vorgesetzten.
2. **Inbetriebnahme:** Erfassung im Inventar, Einrichtung nach Standard (Updates, Verschlüsselung – bei Notebooks und Tablets mit Start-PIN –, Virenschutz, Einbindung in Datensicherung und Überwachung, bei Notebooks dauerhaft verbundenes VPN), Änderung voreingestellter Passwörter.
3. **Übergabe:** Dokumentation von Empfänger und Datum. Der Empfänger bestätigt den Erhalt.
4. **Betrieb:** regelmäßige Updates gemäß [Schwachstellen- und Patchmanagement](patch_management.md).
5. **Rückgabe:** bei Austritt oder Gerätewechsel; Prüfung auf Vollständigkeit und Zustand.
6. **Aussonderung:** sichere Löschung bzw. Vernichtung der Datenträger durch die IT-Verantwortlichen oder einen zertifizierten Entsorger (siehe [Informationssicherheits-Richtlinie, Abschnitt 18](it_sec_policy.md#18-entsorgung-von-dokumenten-und-datenträgern)). Der Nachweis der Löschung bzw. Vernichtung wird aufbewahrt; das Gerät wird im Inventar als „ausgesondert“ markiert.

## 6 Abgleich und Überprüfung

- Das Inventar wird mindestens vierteljährlich mit den Ergebnissen des automatischen Netzwerkscans abgeglichen. Unbekannte Geräte werden umgehend identifiziert und – falls nicht freigegeben – vom Netzwerk entfernt (siehe [Informationssicherheits-Richtlinie, Abschnitt 3.2](it_sec_policy.md#32-netzwerkanschluss)).
- Software- und Lizenzstände werden mindestens halbjährlich geprüft. Nicht mehr benötigte Software wird deinstalliert, nicht mehr benötigte Lizenzen und Dienste werden gekündigt.
- Mindestens einmal jährlich, gemeinsam mit der Überprüfung der Zugriffsrechte (siehe [Zugriffs- und Berechtigungsmanagement, Abschnitt 4](iam_checklist.md#4-dokumentation-und-regelmäßige-überprüfung)), wird das gesamte Inventar auf Vollständigkeit und Richtigkeit geprüft. Dabei werden insbesondere Geräte und Software ermittelt, deren Herstellersupport in den nächsten zwölf Monaten endet, damit ihr Ersatz rechtzeitig geplant werden kann.

| Datum der Überprüfung | Art | Ergebnis / Abweichungen | Geprüft durch |
|---|---|---|---|
| | ☐ Netzwerkabgleich ☐ Software/Lizenzen ☐ Jahresprüfung | | |
