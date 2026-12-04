# Notfallplan

| Angabe | Wert |
|---|---|
| Version | [1.0] |
| Stand | [TT.MM.JJJJ] |
| Freigegeben durch | [Name, Geschäftsführung] |
| Nächste Überprüfung | [TT.MM.JJJJ] |

*(Funktions-)Bezeichnungen, die in der männlichen Form genannt werden, beziehen sich auf weibliche und männliche Personen gleichermaßen.*

Dieser Notfallplan ergänzt die [Informationssicherheits-Richtlinie](it_sec_policy.md). Begriffe wie „IT-Verantwortliche“ werden dort definiert. Zur Dokumentation eines Notfalls dient das [Notfall-Logbuch](emergency_log.md).

> **Wichtig:** Dieser Notfallplan ist **ausgedruckt** aufzubewahren – bei jedem Mitglied des Notfallteams und am Notfallstandort. Bei einem Hackerangriff oder einem Ausfall der IT ist die elektronische Version unter Umständen nicht erreichbar. Nach jeder Änderung sind die ausgedruckten Exemplare auszutauschen.

---

## Inhalt

1. [Zielsetzung](#1-zielsetzung)
2. [Umfang](#2-umfang)
3. [Notfallteam](#3-notfallteam)
4. [Alarmierung und Kommunikation](#4-alarmierung-und-kommunikation)
5. [Ressourcen](#5-ressourcen)
   - [5.1 Systeme und Anwendungen](#51-systeme-und-anwendungen)
   - [5.2 Dokumente](#52-dokumente)
   - [5.3 Spezielle Ressourcen](#53-spezielle-ressourcen)
   - [5.4 Passwörter und Token](#54-passwörter-und-token)
   - [5.5 Zuliefernde Services](#55-zuliefernde-services)
6. [Notfallmaßnahmen](#6-notfallmaßnahmen)
   - [6.1 Maßnahmen bei (vorübergehender) Nichtverfügbarkeit der IT-Systeme](#61-maßnahmen-bei-vorübergehender-nichtverfügbarkeit-der-it-systeme)
   - [6.2 Maßnahmen bei Datenverlust](#62-maßnahmen-bei-datenverlust)
   - [6.3 Maßnahmen bei Komplettverlust des Standortes](#63-maßnahmen-bei-komplettverlust-des-standortes)
   - [6.4 Maßnahmen bei anderen Vorfällen](#64-maßnahmen-bei-anderen-vorfällen)
   - [6.5 Maßnahmen bei einem Hackerangriff](#65-maßnahmen-bei-einem-hackerangriff)
7. [Wichtige Kontaktdaten](#7-wichtige-kontaktdaten)
   - [7.1 IT und Sicherheit](#71-it-und-sicherheit)
   - [7.2 Behörden](#72-behörden)
   - [7.3 Kunden](#73-kunden)
   - [7.4 Lieferanten](#74-lieferanten)
   - [7.5 Partner](#75-partner)

---

## 1 Zielsetzung

Ziel dieses Notfallplans ist es, die notwendigen Voraussetzungen für die Wiederherstellung aller wesentlichen, kritischen Geschäftstätigkeiten des Unternehmens zu schaffen. Mithilfe dieses Notfallplans sollen alle Mitglieder des Notfallteams in der Lage sein, nach einem Notfall den Geschäftsbetrieb wieder aufzunehmen bzw. mithilfe von Workarounds die notwendigen Aktivitäten so durchzuführen, dass die Mindestanforderungen an den Betrieb sichergestellt sind.

Dieser Notfallplan muss mindestens einmal jährlich aktualisiert und anschließend in einem Praxistest auf Tauglichkeit und Umsetzbarkeit überprüft werden.

**Durchführung des Praxistests**

Der Praxistest kann als Planspiel durchgeführt werden: Das Notfallteam spielt gemeinsam ein realistisches Szenario durch, z. B. „Montag früh sind alle Dateien verschlüsselt und ein Erpresserschreiben wird angezeigt“. Dabei wird insbesondere geprüft:

- Sind alle Kontaktdaten aktuell und erreichbar?
- Liegt der Notfallplan ausgedruckt vor und weiß jeder, wo?
- Weiß jedes Mitglied des Notfallteams, was zu tun ist?
- Funktioniert die Wiederherstellung aus der Datensicherung in der vorgesehenen Zeit?
- Funktionieren die Kommunikationswege bei einem Ausfall von E-Mail und Telefonanlage?

Ergebnisse und festgestellte Verbesserungen werden dokumentiert und in den Notfallplan übernommen.

Zusätzlich wird nach jedem tatsächlichen Notfall eine Nachbesprechung durchgeführt und der Notfallplan bei Bedarf angepasst.

## 2 Umfang

*Kurzbeschreibung der wesentlichen Geschäftstätigkeiten des Unternehmens, auf die sich dieser Notfallplan bezieht (übersichtlich und stichwortartig, keine Beschreibung von Detailaktivitäten).*

Zum Beispiel:

- Betreuung von Kunden
- Verkauf
- Buchhaltung
- Berichtswesen
- …

## 3 Notfallteam

| Funktion | Name | Aufgabe im Notfall | Mobiltelefon | Zweite Telefonnummer |
|---|---|---|---|---|
| Krisenmanager | [Name] | erklärt den Notfall, trifft Entscheidungen, Kommunikation nach außen | [Telefon] | [Telefon] |
| Stellvertretender Krisenmanager | [Name] | vertritt den Krisenmanager | [Telefon] | [Telefon] |
| IT-Verantwortlicher | [Name] | technische Koordination, Kontakt zu IT- und DFIR-Dienstleister | [Telefon] | [Telefon] |
| Kommunikation | [Name] | Information von Mitarbeitern, Kunden und Partnern nach Vorgabe des Krisenmanagers | [Telefon] | [Telefon] |
| Notfallteammitglied | [Name] | [Aufgabe] | [Telefon] | [Telefon] |

## 4 Alarmierung und Kommunikation

**Notfall erklären**

Ob ein Notfall vorliegt, entscheidet der Krisenmanager bzw. bei dessen Abwesenheit sein Stellvertreter. Im Zweifel ist der Notfall lieber früh als zu spät zu erklären. Jeder Mitarbeiter meldet Auffälligkeiten unverzüglich den IT-Verantwortlichen (siehe [Informationssicherheits-Richtlinie, Abschnitt 23](it_sec_policy.md#23-meldung-von-sicherheitsvorfällen-und-fehlerkultur)).

**Meldekette**

1. Wer einen Vorfall bemerkt, informiert sofort telefonisch die IT-Verantwortlichen bzw. den Vorgesetzten.
2. Die IT-Verantwortlichen informieren den Krisenmanager.
3. Der Krisenmanager erklärt gegebenenfalls den Notfall und alarmiert das Notfallteam sowie – je nach Vorfall – DFIR-Dienstleister und Cyberversicherung.
4. Das Notfallteam informiert die Mitarbeiter über die nächsten Schritte.
5. Der Krisenmanager entscheidet, ob und wann Kunden, Partner und Behörden informiert werden.

Ab der Erklärung des Notfalls wird ein [Notfall-Logbuch](emergency_log.md) geführt.

**Kommunikationswege bei einem Ausfall der IT**

- Die Alarmierung erfolgt telefonisch über Mobiltelefone – nicht per E-Mail, da das E-Mail-System ausgefallen oder kompromittiert sein kann.
- Die Kontaktdaten aus [Abschnitt 3](#3-notfallteam) und [Abschnitt 7](#7-wichtige-kontaktdaten) liegen ausgedruckt vor.
- Ausweichkanal, falls die Telefonie nicht funktioniert: [z. B. SMS oder eine freigegebene Messenger-Gruppe auf den Firmenhandys].
- Treffpunkt des Notfallteams, falls keine Verbindung möglich ist: [Ort].

**Kommunikation nach außen**

- Auskünfte an Kunden, Partner, Medien und Behörden erteilt ausschließlich der Krisenmanager oder eine von ihm beauftragte Person.
- Mitarbeiter geben keine Auskünfte über den Vorfall und veröffentlichen nichts darüber, auch nicht in sozialen Netzwerken.
- Für die Information von Mitarbeitern und Kunden sollten Textvorlagen vorab vorbereitet werden, damit im Ernstfall rasch und einheitlich informiert werden kann.

**Notfall beenden und Rückkehr zum Normalbetrieb**

Das Ende des Notfalls erklärt ausschließlich der Krisenmanager bzw. bei dessen Abwesenheit sein Stellvertreter. Voraussetzungen sind:

- Die kritischen Systeme aus [Abschnitt 5.1](#51-systeme-und-anwendungen) sind wiederhergestellt und funktionieren.
- Die wiederhergestellten Daten wurden auf Vollständigkeit geprüft; fehlende Daten sind erfasst und ihre Nacherfassung ist organisiert.
- Bei einem Hackerangriff: Die Ursache ist gefunden und beseitigt, und der DFIR-Dienstleister hat die Systeme freigegeben.

Für die Rückkehr zum Normalbetrieb gilt:

1. Der Krisenmanager erklärt das Ende des Notfalls und hält Zeitpunkt und Begründung im Notfall-Logbuch fest.
2. Das Notfallteam informiert die Mitarbeiter und gegebenenfalls Kunden und Partner.
3. Überbrückende Notfallaktivitäten (z. B. Papierformulare) werden beendet und die dabei erfassten Daten in die Systeme nachgetragen.
4. Die IT-Verantwortlichen überwachen die Systeme in den folgenden Wochen verstärkt.
5. Spätestens zwei Wochen nach dem Ende des Notfalls findet eine Nachbesprechung statt: Was ist gut gelaufen, was nicht? Die Ergebnisse fließen in diesen Notfallplan ein.

## 5 Ressourcen

### 5.1 Systeme und Anwendungen

*Hier sind sämtliche Systeme zu erfassen, die auch im Notbetrieb unbedingt benötigt werden:*

- *Wiederherstellungsreihenfolge: In welcher Reihenfolge werden die Systeme wiederhergestellt? Dabei sind Abhängigkeiten zu beachten (z. B. benötigt das Kassensystem einen Internetzugang).*
- *Wiederverfügbarkeit erforderlich nach: Wie lange darf das System höchstens ausfallen?*
- *Maximal tolerierbarer Datenverlust: Wie viele Daten dürfen höchstens verloren gehen? Danach richtet sich, wie oft die Datensicherung laufen muss – bei „1 Tag“ mindestens täglich.*

| Reihenfolge | System / Anwendung | Wiederverfügbarkeit erforderlich nach | Maximal tolerierbarer Datenverlust |
|---|---|---|---|
| 1 | *Beispiel:* Internetzugang und Telefon | 1 Stunde | – |
| 2 | *Beispiel:* Kassensystem / Kartenterminal | 1 Stunde | 1 Tag |
| 3 | *Beispiel:* E-Mail | 4 Stunden | 1 Tag |
| 4 | *Beispiel:* Auftragsverwaltung / Warenwirtschaft | 4 Stunden | 1 Tag |
| 5 | *Beispiel:* Dateiablage (Netzlaufwerk oder Firmen-Cloud) | 8 Stunden | 1 Tag |
| 6 | *Beispiel:* Webseite / Onlineshop | 24 Stunden | 1 Woche |
| 7 | *Beispiel:* Buchhaltung und Lohnverrechnung bzw. Lohnabrechnung | 3 Tage (bzw. vor dem nächsten Lohnlauf) | 1 Tag |
| [Nr.] | [System] | [Zeit] | [Zeit] |

*Die Beispielwerte sind an den eigenen Bedarf anzupassen bzw. zu löschen. Der maximal tolerierbare Datenverlust muss mit der Sicherungshäufigkeit im [Datensicherungskonzept](backup_concept.md) übereinstimmen.*

### 5.2 Dokumente

*Stichwortartig alle Dokumente anführen, die für das Tagesgeschäft oder längerfristig benötigt werden. Werden diese am Hauptstandort gelagert, muss im schlimmsten Fall von einem Totalverlust der Papierdokumente ausgegangen werden. Alle hier angeführten Dokumente müssen daher gescannt und elektronisch am Ersatzstandort zugänglich sein.*

Zum Beispiel:

- Miet-, Leasing- und Versicherungsverträge (inklusive Polizze bzw. Versicherungsschein einer Cyberversicherung)
- wichtige Kunden- und Lieferantenverträge
- Gesellschaftsvertrag, Firmenbuchauszug (AT) bzw. Handelsregisterauszug (DE), Gewerbeberechtigung (AT) bzw. Gewerbeanmeldung (DE)
- Dienstverträge und Personalunterlagen
- Buchhaltungs- und Steuerunterlagen, die aufbewahrt werden müssen
- Softwareverträge und Lizenzschlüssel
- IT-Dokumentation (z. B. Netzwerkplan, Liste der Geräte und Zugänge)
- Zertifikate, Prüfberichte und behördliche Genehmigungen

### 5.3 Spezielle Ressourcen

*Stichwortartig alle sonstigen Ressourcen anführen, die für die Geschäftsprozesse unverzichtbar sind. Alle hier angeführten Ressourcen müssen am Ersatzstandort hinterlegt oder leicht wiederzubeschaffen sein.*

Zum Beispiel:

- Firmenstempel, Vordrucke, Lieferschein- und Rechnungsblöcke für die Abwicklung auf Papier
- Ersatz-Notebook oder Ersatz-PC
- mobiler Internetzugang (z. B. LTE/5G-Router oder Hotspot über das Firmenhandy)
- Bankkarten und Geräte zur Freigabe von Zahlungen
- Signaturkarte der Registrierkasse (AT) bzw. TSE der Kasse (DE)
- Schlüssel und Zutrittskarten
- Spezialmaschinen, Werkzeuge oder Etikettendrucker

### 5.4 Passwörter und Token

*Es ist sicherzustellen, dass alle für die Systeme benötigten Passwörter an einem sicheren Ort hinterlegt sind (z. B. im Passwortmanager). Besondere Anforderungen sind hier aufzulisten.*

Zum Beispiel:

- Notfallzugang zum Passwortmanager
- Administratorzugänge zu Server, Router, Firewall und WLAN
- Wiederherstellungsschlüssel der Festplattenverschlüsselung
- Wiederherstellungscodes und Hardware-Token für die Mehr-Faktor-Authentifizierung
- Zugänge zu Online-Banking und Behördenportalen – Österreich: FinanzOnline, Unternehmensserviceportal (USP), ELDA; Deutschland: ELSTER, sv.net
- Zugänge zu Domain, Hosting und Webseite
- Zugänge zu Cloud-Diensten (z. B. E-Mail, Firmen-Cloud, Datensicherung)

**Notfallumschlag**

Für den Fall, dass der Passwortmanager nicht erreichbar ist oder die zuständigen Personen ausfallen, werden die wichtigsten Zugangsdaten in einem versiegelten Notfallumschlag hinterlegt:

- Inhalt: insbesondere der Notfallzugang zum Passwortmanager, die Zugangsdaten der Notfall-Administratorkonten (siehe [Zugriffs- und Berechtigungsmanagement, Abschnitt 8](iam_checklist.md#8-notfall-administratorkonten-break-glass)), die Wiederherstellungsschlüssel der Festplattenverschlüsselung und die Wiederherstellungscodes für die Mehr-Faktor-Authentifizierung der wichtigsten Konten.
- Aufbewahrung: in einem Tresor oder Bankschließfach, getrennt vom Hauptstandort bzw. feuergeschützt.
- Zugriff: nur durch den Krisenmanager bzw. die Geschäftsführung. Jede Öffnung wird dokumentiert; anschließend werden die betroffenen Zugangsdaten geändert und der Umschlag erneuert.
- Aktualität: Der Umschlag wird bei jeder Änderung der enthaltenen Zugangsdaten erneuert.

### 5.5 Zuliefernde Services

*Hier ist zu beschreiben, welche zuliefernden Services auch im Notfall unbedingt benötigt werden. Das können interne oder externe Lieferanten sein.*

Zum Beispiel:

- Internet- und Telefonanbieter
- Stromversorgung
- IT-Dienstleister
- Cloud- und Hosting-Anbieter (z. B. für E-Mail, Webseite, Datensicherung)
- Steuerberater bzw. Lohnverrechnung (AT) / Lohnabrechnung (DE)
- Bank und Zahlungsdienstleister (z. B. Kartenterminal)
- Paket- und Logistikdienste
- Lieferanten für wichtige Rohstoffe oder Waren

## 6 Notfallmaßnahmen

### 6.1 Maßnahmen bei (vorübergehender) Nichtverfügbarkeit der IT-Systeme

*Hier sind die möglichen Probleme durch eine vorübergehende Nichtverfügbarkeit der IT-Systeme zu beschreiben.*

Weiters sind die technischen Maßnahmen zu beschreiben, mit denen IT-Systeme nach einem Teil- oder Gesamtverlust wiederhergestellt werden:

- gegebenenfalls Beschaffung von Hardware
- Installation und Konfiguration der Betriebssysteme
- Installation der Anwendungssoftware
- Wiederherstellung der Daten aus der Datensicherung (siehe [Datensicherungskonzept](backup_concept.md))

Bis alle Systeme wieder zur Verfügung stehen, sind überbrückende Notfallaktivitäten durchzuführen, um die wichtigsten tagesaktuellen Aufgaben abzudecken – z. B. telefonische Abwicklung, Rückgriff auf Papierformulare oder Ähnliches. Diese Notfallaktivitäten müssen alle in [Abschnitt 5.1](#51-systeme-und-anwendungen) aufgelisteten Systeme abdecken.

| Problem durch Geschäftsunterbrechung | Ursache | Auswirkungen | Maßnahmen / Workarounds | Zeitliche Anforderung |
|---|---|---|---|---|
| *Beispiel:* Zahlungen können nicht elektronisch gebucht werden | Zahlungssystem steht nicht zur Verfügung | Kundenaufträge können nicht bearbeitet werden | Erfassung auf Papier und Nacherfassung, sobald das System wieder zur Verfügung steht | Start innerhalb von 2 Stunden ab Notfallbeginn |
| [Problem] | [Ursache] | [Auswirkungen] | [Maßnahmen] | [Zeit] |
| [Problem] | [Ursache] | [Auswirkungen] | [Maßnahmen] | [Zeit] |

*Das Beispiel löschen und die eigenen Probleme und Workarounds erfassen.*

### 6.2 Maßnahmen bei Datenverlust

*Hier sind die technischen Maßnahmen zu beschreiben, mit denen Daten nach einem Teil- oder Gesamtverlust wiederhergestellt werden (z. B. nach einem Angriff mit Verschlüsselungstrojanern).* Dabei gilt:

- Ist ein Hackerangriff die Ursache, erfolgt die Wiederherstellung erst nach Freigabe durch den DFIR-Dienstleister (siehe [Abschnitt 6.5](#65-maßnahmen-bei-einem-hackerangriff)).
- Neuaufsetzen der Systeme (falls erforderlich).
- Vor dem Einspielen ist zu prüfen, ob die Datensicherung vollständig und frei von Schadsoftware ist. Angreifer befinden sich oft schon Wochen vor dem eigentlichen Angriff im System; gegebenenfalls ist eine ältere Datensicherung zu verwenden.
- Wiederherstellung der Daten aus der Datensicherung (Bänder, Festplatten, Cloud-Speicher etc.) in der Reihenfolge gemäß [Abschnitt 5.1](#51-systeme-und-anwendungen).
- Nach der Wiederherstellung sind Funktion und Vollständigkeit der Daten zu prüfen.
- Es ist festzuhalten, welche Daten seit der letzten Datensicherung fehlen, und deren Nacherfassung zu organisieren (z. B. aus E-Mails, Papierbelegen oder durch Rückfragen bei Kunden und Lieferanten).

### 6.3 Maßnahmen bei Komplettverlust des Standortes

Ist der Hauptstandort nicht verfügbar (z. B. durch einen Brand), ist auf Beschluss des Krisenmanagers unverzüglich der Notfallstandort aufzusuchen (Adresse: [Adresse]). Dies betrifft nur die benannten Mitglieder des Notfallteams. Alle anderen Mitarbeiter werden gebeten, nach Hause zu gehen und sich telefonisch für weitere Anweisungen bereitzuhalten.

Die Notfall-Arbeitsplätze befinden sich im [Stockwerk], Raum [Raum], am Notfallstandort (Adresse: [Adresse]).

Gibt es keinen eigenen Notfallstandort, arbeitet das Notfallteam – soweit möglich – im Homeoffice mit Geräten des Unternehmens (siehe [Informationssicherheits-Richtlinie, Abschnitt 15](it_sec_policy.md#15-homeoffice-und-fernzugriff-vpn)).

*Hier sind alle Aktivitäten zu beschreiben, die unmittelbar nach dem Bezug des Notfallstandortes durchzuführen sind.*

Zum Beispiel: Information von Kunden und Geschäftspartnern

### 6.4 Maßnahmen bei anderen Vorfällen

*Hier sind sonstige Notfälle zu beschreiben, die für das Unternehmen relevant sein könnten, und wie dabei vorzugehen ist.*

Zum Beispiel: Datendiebstahl, Einbruch, Brand, längerer Stromausfall, Ausfall wichtiger Mitarbeiter, …

Für Hackerangriffe gilt [Abschnitt 6.5](#65-maßnahmen-bei-einem-hackerangriff).

### 6.5 Maßnahmen bei einem Hackerangriff

Bei einem Hackerangriff zählt jede Minute. Gleichzeitig können überstürzte Maßnahmen Spuren vernichten oder den Schaden vergrößern. Daher ist in folgender Reihenfolge vorzugehen.

**Sofortmaßnahmen**

1. Ruhe bewahren und nichts löschen.
2. Betroffene Geräte vom Netzwerk trennen (Netzwerkkabel ziehen, WLAN ausschalten), aber nicht herunterfahren – so bleiben wichtige Spuren erhalten.
3. Die IT-Verantwortlichen und den Krisenmanager sofort telefonisch informieren – nicht per E-Mail, da das E-Mail-System betroffen sein kann.
4. Den DFIR-Dienstleister (Dienstleister für digitale Forensik und Incident Response) sofort telefonisch informieren, damit er die forensische Untersuchung vornimmt und die weiteren Schritte begleitet (Kontakt siehe [Abschnitt 7.1](#71-it-und-sicherheit)). Bis dahin keine Systeme bereinigen, löschen oder neu aufsetzen, da sonst Spuren verloren gehen.
5. Besteht eine Cyberversicherung, diese informieren, bevor weitere Maßnahmen gesetzt werden. Viele Versicherungen verlangen, dass sie frühzeitig eingebunden werden.
6. Das [Notfall-Logbuch](emergency_log.md) beginnen: Was wurde wann bemerkt, wer hat was getan? Erpresserschreiben und Fehlermeldungen fotografieren.

**Weiteres Vorgehen**

- Gemeinsam mit dem DFIR-Dienstleister das Ausmaß ermitteln: Welche Geräte, Benutzerkonten und Daten sind betroffen, und wie sind die Angreifer eingedrungen?
- Alle betroffenen Passwörter von einem sicheren, nicht betroffenen Gerät aus ändern – zuerst E-Mail, Administratorzugänge und Online-Banking.
- Systeme erst wiederherstellen, wenn der DFIR-Dienstleister die Ursache gefunden hat und diese beseitigt ist. Nur geprüfte, saubere Datensicherungen einspielen (siehe [Abschnitt 6.2](#62-maßnahmen-bei-datenverlust)).
- Meldepflichten prüfen:
  - Sind personenbezogene Daten betroffen, ist der Vorfall unverzüglich, spätestens binnen 72 Stunden, an die zuständige Datenschutz-Aufsichtsbehörde zu melden (Österreich: Datenschutzbehörde; Deutschland: Datenschutz-Aufsichtsbehörde des jeweiligen Bundeslandes).
  - Hat die Datenschutzverletzung voraussichtlich ein hohes Risiko für die betroffenen Personen zur Folge (z. B. bei gestohlenen Zugangs-, Bank- oder Gesundheitsdaten), sind auch die betroffenen Personen unverzüglich zu informieren (Art. 34 DSGVO). Die Benachrichtigung beschreibt in klarer und einfacher Sprache, was passiert ist, welche Folgen wahrscheinlich sind, welche Maßnahmen ergriffen wurden und was die Betroffenen selbst tun können (z. B. Passwörter ändern).
  - Fällt das Unternehmen unter die NIS-2-Umsetzung (Österreich: NISG 2026; Deutschland: NIS-2-Umsetzungsgesetz bzw. BSI-Gesetz), sind erhebliche Sicherheitsvorfälle gestuft zu melden: Frühwarnung spätestens binnen 24 Stunden, Meldung binnen 72 Stunden, Abschlussbericht nach einem Monat. Die Meldung geht in Österreich an das zuständige Computer-Notfallteam (CSIRT), in Deutschland an das BSI.
- Anzeige bei der Polizei erstatten:
  - Österreich: jede Polizeiinspektion oder die Meldestelle against-cybercrime@bmi.gv.at
  - Deutschland: jede Polizeidienststelle oder die Zentrale Ansprechstelle Cybercrime (ZAC) für die Wirtschaft beim Landeskriminalamt des jeweiligen Bundeslandes
- Betroffene Kunden und Partner informieren. Die Kommunikation nach außen erfolgt ausschließlich durch den Krisenmanager (siehe [Abschnitt 4](#4-alarmierung-und-kommunikation)).
- Nach Abschluss den Vorfall nachbesprechen und diesen Notfallplan bei Bedarf anpassen.

**Typische Fälle und zusätzliche Maßnahmen**

*Verschlüsselungstrojaner (Ransomware)* – Dateien lassen sich nicht mehr öffnen, ein Erpresserschreiben wird angezeigt:

- Alle Geräte vom Netzwerk trennen, nicht nur das erste betroffene.
- Datensicherungen sofort vom Netzwerk trennen, damit sie nicht ebenfalls verschlüsselt werden.
- Kein Lösegeld zahlen und keinen Kontakt zu den Erpressern aufnehmen, ohne vorher mit dem DFIR-Dienstleister, der Versicherung und der Polizei gesprochen zu haben.

*Gehacktes E-Mail-Konto* – Kontakte erhalten seltsame E-Mails, es gibt unbekannte Weiterleitungen oder gesendete Nachrichten:

- Passwort ändern, alle aktiven Sitzungen abmelden und die Mehr-Faktor-Authentifizierung prüfen.
- Weiterleitungen und Posteingangsregeln prüfen und unbekannte Einträge löschen.
- Kontakte warnen, dass sie keine Links oder Anhänge aus den verdächtigen E-Mails öffnen sollen.

*Betrügerische Überweisung (CEO Fraud, gefälschte Rechnung)* – eine Zahlung wurde auf ein falsches Konto veranlasst:

- Sofort die Bank anrufen und die Überweisung zurückrufen lassen. Je schneller, desto größer die Chance, das Geld zurückzubekommen.
- Anzeige bei der Polizei erstatten.
- Den echten Lieferanten bzw. Geschäftspartner über eine bekannte Telefonnummer informieren.

*Phishing-Link angeklickt oder Zugangsdaten eingegeben:*

- Das betroffene Passwort sofort ändern.
- Die IT-Verantwortlichen informieren und das Gerät prüfen lassen.

*Gehackte Webseite:*

- Vorgehen gemäß dem Notfallplan im Leitfaden [Schutz des eigenen Internetauftritts](web_sec_checklist.md#9-notfallplan-bei-einem-angriff).

## 7 Wichtige Kontaktdaten

*Hier sind alle wichtigen Kontaktdaten (Name, Telefonnummer, E-Mail-Adresse, Postadresse) zu erfassen, die im Notfall und für die Geschäftstätigkeit benötigt werden. Es ist davon auszugehen, dass diese Daten bei einem Totalverlust des Hauptstandortes oder einem Hackerangriff weder auf Papier noch elektronisch zur Verfügung stehen. Sie sind daher auszudrucken und bei den Mitgliedern des Notfallteams sowie am Notfallstandort jederzeit verfügbar zu halten. Die internen Kontakte stehen zusätzlich in der [Informationssicherheits-Richtlinie unter „Wichtige Kontakte“](it_sec_policy.md#wichtige-kontakte).*

### 7.1 IT und Sicherheit

| Funktion | Firma / Name | Telefon (auch außerhalb der Geschäftszeiten) | E-Mail | Kunden- / Vertragsnummer |
|---|---|---|---|---|
| DFIR-Dienstleister | [Firma] | [Telefon] | [E-Mail] | [Nummer] |
| IT-Dienstleister / IT-Verantwortliche | [Firma] | [Telefon] | [E-Mail] | [Nummer] |
| Cyberversicherung (Schadensmeldung) | [Firma] | [Telefon] | [E-Mail] | [Polizzen- bzw. Versicherungsscheinnummer] |
| Bank (Notfall- und Sperrnummer) | [Bank] | [Telefon] | [E-Mail] | [Kundennummer] |
| Hosting-Provider | [Firma] | [Telefon] | [E-Mail] | [Kundennummer] |
| Domain-Registrar | [Firma] | [Telefon] | [E-Mail] | [Kundennummer] |
| Internet- und Telefonanbieter | [Firma] | [Telefon] | [E-Mail] | [Kundennummer] |

### 7.2 Behörden

*Nicht zutreffendes Land streichen und Platzhalter für das eigene Bundesland ergänzen.*

| Behörde | Land | Telefon | E-Mail / Webseite | Anmerkung |
|---|---|---|---|---|
| Polizei-Notruf | Österreich | 133 | – | bei akuter Gefahr |
| Polizei-Notruf | Deutschland | 110 | – | bei akuter Gefahr |
| Meldestelle Cybercrime des Bundesministeriums für Inneres | Österreich | – | against-cybercrime@bmi.gv.at | Anzeige |
| Zentrale Ansprechstelle Cybercrime (ZAC), LKA [Bundesland] | Deutschland | [Telefon] | [E-Mail] | Anzeige und Beratung für Unternehmen |
| Datenschutzbehörde | Österreich | [Telefon] | www.dsb.gv.at | Meldung von Datenschutzverletzungen |
| Datenschutz-Aufsichtsbehörde [Bundesland] | Deutschland | [Telefon] | [Webseite] | Meldung von Datenschutzverletzungen |
| Zuständiges CSIRT | Österreich | [Telefon] | [E-Mail] | nur für Einrichtungen nach NISG 2026 |
| Bundesamt für Sicherheit in der Informationstechnik (BSI) | Deutschland | [Telefon] | [Meldeportal] | nur für Einrichtungen nach NIS-2-Umsetzungsgesetz |
| [Behörde] | | | | |

### 7.3 Kunden

| Firma | Name | Telefon | E-Mail | Adresse | Anmerkung |
|---|---|---|---|---|---|
| [Firma] | | | | | |
| | | | | | |
| | | | | | |

### 7.4 Lieferanten

| Firma | Name | Telefon | E-Mail | Adresse | Anmerkung |
|---|---|---|---|---|---|
| [Firma] | | | | | |
| | | | | | |
| | | | | | |

### 7.5 Partner

| Firma | Name | Telefon | E-Mail | Adresse | Anmerkung |
|---|---|---|---|---|---|
| [Firma] | | | | | |
| | | | | | |
| | | | | | |