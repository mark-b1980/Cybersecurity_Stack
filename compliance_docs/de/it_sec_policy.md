# Informationssicherheits-Richtlinie

| Angabe | Wert |
|---|---|
| Version | [1.0] |
| Gültig ab | [TT.MM.JJJJ] |
| Freigegeben durch | [Name, Geschäftsführung] |
| Nächste Überprüfung | [TT.MM.JJJJ] |

Diese Richtlinie wird mindestens einmal jährlich überprüft und bei Bedarf angepasst.

*(Funktions-)Bezeichnungen, die in der männlichen Form genannt werden, beziehen sich auf weibliche und männliche Personen gleichermaßen. Mitarbeiter sind berechtigt, diese (Funktions-)Bezeichnung in der geschlechtsspezifischen Form zu verwenden.*

Diese Richtlinie stellt verbindliche Anordnungen für alle Mitarbeiter der **[FIRMENNAME]** (im Folgenden „das Unternehmen“) und deren verbundenen Unternehmen dar, die im Rahmen ihrer Dienstverhältnisse die IT-Infrastruktur samt IT-Systemen für die Abwicklung von Geschäftsprozessen nutzen.

IT-Verantwortliche im Sinne dieser Richtlinie sind die vom Unternehmen mit der Betreuung der IT beauftragten Personen – interne Mitarbeiter oder ein externer IT-Dienstleister.

**Fehler können jedem passieren.** Wichtig ist, sie sofort zu melden – wer das tut, hat keine Nachteile zu befürchten (siehe [Abschnitt 23](#23-meldung-von-sicherheitsvorfällen-und-fehlerkultur)).

## Wichtige Kontakte

Sicherheitsvorfälle und Verdachtsfälle sind möglichst telefonisch zu melden.

| Funktion | Name | Telefon | E-Mail |
|---|---|---|---|
| IT-Verantwortliche | [Name] | [Telefon] | [E-Mail] |
| Vertretung / Notfall außerhalb der Geschäftszeiten | [Name] | [Telefon] | [E-Mail] |
| Geschäftsführung | [Name] | [Telefon] | [E-Mail] |
| Ansprechpartner Datenschutz | [Name] | [Telefon] | [E-Mail] |

## Mitgeltende Dokumente

Diese Richtlinie wird durch folgende Dokumente ergänzt:

| Dokument | Inhalt | Zielgruppe |
|---|---|---|
| [Notfallplan](emergency_plan.md) | Vorgehen bei Ausfällen, Datenverlust und Hackerangriffen | Notfallteam, Geschäftsführung |
| [Notfall-Logbuch](emergency_log.md) | Vorlage zur Dokumentation eines Notfalls | Notfallteam |
| [Zugriffs- und Berechtigungsmanagement](iam_checklist.md) | Vergabe, Überprüfung und Entzug von Zugriffsrechten | IT-Verantwortliche, Vorgesetzte |
| [Datensicherungskonzept](backup_concept.md) | Umfang, Ablauf und Prüfung der Datensicherung | IT-Verantwortliche |
| [Inventar der Geräte und Software](asset_inventory.md) | Verzeichnis aller IT-Geräte, Programme und Online-Dienste | IT-Verantwortliche |
| [Schwachstellen- und Patchmanagement](patch_management.md) | Erkennen und Beheben von Sicherheitslücken | IT-Verantwortliche |
| [Schutz des eigenen Internetauftritts](web_sec_checklist.md) | Absicherung von Webseite, Domain und E-Mail-Domain | Verantwortliche für die Webseite |

---

## Inhalt

1. [Einstufung von Informationen](#1-einstufung-von-informationen)
2. [Sicherer Umgang mit personenbezogenen Daten](#2-sicherer-umgang-mit-personenbezogenen-daten)
3. [Hardware](#3-hardware)
   - [3.1 Computer und mobile Endgeräte](#31-computer-und-mobile-endgeräte)
   - [3.2 Netzwerkanschluss](#32-netzwerkanschluss)
4. [Software](#4-software)
   - [4.1 Anschaffungen von Software](#41-anschaffungen-von-software)
   - [4.2 Software-Installation](#42-software-installation)
   - [4.3 Updates](#43-updates)
5. [Passwörter und Benutzerkonten](#5-passwörter-und-benutzerkonten)
6. [Eintritt, Wechsel und Austritt von Mitarbeitern](#6-eintritt-wechsel-und-austritt-von-mitarbeitern)
7. [Verlassen des Arbeitsplatzes und Clean Desk](#7-verlassen-des-arbeitsplatzes-und-clean-desk)
8. [Zutritt und Besucher](#8-zutritt-und-besucher)
9. [Internet-Anwendungen (E-Mail, Web)](#9-internet-anwendungen-e-mail-web)
   - [9.1 Abwehr von Schadprogrammen (Firewall/Virenschutz)](#91-abwehr-von-schadprogrammen-firewallvirenschutz)
   - [9.2 Nutzungsrichtlinien](#92-nutzungsrichtlinien)
10. [Künstliche Intelligenz (KI)](#10-künstliche-intelligenz-ki)
11. [Messenger, Videokonferenzen und Dateifreigaben](#11-messenger-videokonferenzen-und-dateifreigaben)
12. [Datenträger/Übertragungsmedien](#12-datenträgerübertragungsmedien)
13. [Datenspeicherung/Datensicherung](#13-datenspeicherungdatensicherung)
14. [E-Mail-Archivierung](#14-e-mail-archivierung)
15. [Homeoffice und Fernzugriff (VPN)](#15-homeoffice-und-fernzugriff-vpn)
16. [Schutzmaßnahmen](#16-schutzmaßnahmen)
    - [16.1 Videounterstützte Überwachung](#161-videounterstützte-überwachung)
    - [16.2 Mehr-Faktor-Authentifizierung (MFA)](#162-mehr-faktor-authentifizierung-mfa)
    - [16.3 E-Mail-Nutzung](#163-e-mail-nutzung)
    - [16.4 Social Engineering/CEO Fraud](#164-social-engineeringceo-fraud)
    - [16.5 Protokollierung und Schwachstellenscans](#165-protokollierung-und-schwachstellenscans)
17. [Drucken und Einscannen von Dokumenten](#17-drucken-und-einscannen-von-dokumenten)
18. [Entsorgung von Dokumenten und Datenträgern](#18-entsorgung-von-dokumenten-und-datenträgern)
19. [Produktionsaufzeichnungen](#19-produktionsaufzeichnungen)
20. [Auditierung/Überprüfung](#20-auditierungüberprüfung)
21. [Anwendung auf Mobiltelefone](#21-anwendung-auf-mobiltelefone)
22. [Schulung und Sensibilisierung](#22-schulung-und-sensibilisierung)
23. [Meldung von Sicherheitsvorfällen und Fehlerkultur](#23-meldung-von-sicherheitsvorfällen-und-fehlerkultur)
24. [Folgen des Zuwiderhandelns](#24-folgen-des-zuwiderhandelns)

---

## 1 Einstufung von Informationen

Alle Informationen im Unternehmen werden einer von drei Schutzstufen zugeordnet. Im Zweifel ist die höhere Stufe zu wählen.

| Stufe | Bedeutung | Beispiele |
|---|---|---|
| Öffentlich | Darf von jedem eingesehen werden. | Webseite, Prospekte, veröffentlichte Preislisten |
| Intern | Nur für Mitarbeiter bestimmt; eine Veröffentlichung richtet geringen Schaden an. | interne Abläufe, Telefonlisten, Dienstpläne |
| Vertraulich | Nur für berechtigte Personen; eine Veröffentlichung kann erheblichen Schaden anrichten. | personenbezogene Daten, Kundendaten, Verträge, Kalkulationen, Gehälter, Zugangsdaten |

Wenn in dieser Richtlinie von vertraulichen Informationen die Rede ist, ist die Stufe „Vertraulich“ gemeint. Personenbezogene Daten sind immer vertraulich (siehe [Abschnitt 2](#2-sicherer-umgang-mit-personenbezogenen-daten)).

## 2 Sicherer Umgang mit personenbezogenen Daten

Personenbezogene Daten sind alle Informationen, die sich auf eine identifizierte oder identifizierbare natürliche Person beziehen – z. B. Name, Adresse, E-Mail-Adresse, Telefonnummer, Geburtsdatum, Personalnummer oder IP-Adresse.

**Besonders schützenswerte personenbezogene Daten** sind Informationen über:

- ethnische Herkunft
- politische Meinungen
- religiöse oder weltanschauliche Überzeugungen
- Gewerkschaftszugehörigkeit
- Gesundheit (z. B. Krankmeldungen, Diagnosen, Behinderungen)
- Sexualleben und sexuelle Orientierung
- genetische Daten
- biometrische Daten zur eindeutigen Identifizierung (z. B. Fingerabdruck, Gesichtserkennung)
- strafrechtliche Verurteilungen und Straftaten (z. B. Strafregisterauszüge)

Diese Daten dürfen nur mit ausdrücklicher schriftlicher Zustimmung der betroffenen Person oder mit gesetzlicher Erlaubnis verarbeitet oder an Dritte weitergegeben werden.

**Ebenfalls streng vertraulich zu behandeln** sind Daten, deren Missbrauch der betroffenen Person erheblich schaden kann:

- Finanzdaten (z. B. Kontonummer/IBAN, Kreditkartendaten, Gehalt, Lohnpfändungen)
- Ausweis- und Identifikationsnummern (z. B. Sozialversicherungsnummer, Ausweis- oder Passnummer, Steuernummer)
- Zugangsdaten (z. B. Benutzernamen und Passwörter)
- Standort- und Bewegungsdaten (z. B. GPS-Daten von Firmenfahrzeugen)
- Personalunterlagen (z. B. Beurteilungen, Verwarnungen)

Diese Daten dürfen nur Personen zugänglich gemacht werden, die sie für ihre Arbeit benötigen. Sie dürfen ausschließlich verschlüsselt gespeichert und übertragen werden (siehe [Abschnitt 12](#12-datenträgerübertragungsmedien)).

## 3 Hardware

Im Netzwerk des Unternehmens dürfen ausnahmslos nur IT-Systeme betrieben werden, die durch die IT-Verantwortlichen des Unternehmens beschafft wurden oder aber deren Inbetriebnahme durch die IT-Verantwortlichen vorab schriftlich freigegeben wurde. Der Betrieb von systemfremder Hardware ist ausdrücklich und ausnahmslos untersagt. Die Weitergabe und die Umverteilung von Hardware unter den einzelnen Mitarbeitern erfolgen ausschließlich durch oder nach schriftlicher Freigabe durch die IT-Verantwortlichen. Dazu zählt auch das Um- und Ausstecken von Netzwerkkabeln. Derartige Maßnahmen sind von den IT-Verantwortlichen im [Inventar der Geräte und Software](asset_inventory.md) nachvollziehbar zu dokumentieren (z. B. Gerät, Mitarbeiter, Datum). Ausgenommen ist das Trennen eines Geräts vom Netzwerk bei Verdacht auf Schadsoftware (siehe [Abschnitt 23](#23-meldung-von-sicherheitsvorfällen-und-fehlerkultur)).

### 3.1 Computer und mobile Endgeräte

Bei allen Computern (Notebooks und Arbeitsplatz-PCs) und mobilen Endgeräten hat der Mitarbeiter nach den Regeln der Sorgfaltspflicht dafür Sorge zu tragen, dass das Gerät – im Büro, im Homeoffice und unterwegs – sicher verwahrt, vor Diebstahl geschützt und nicht von Unbefugten benutzt werden kann. Auf Messen, Veranstaltungen und an ähnlichen öffentlich zugänglichen Orten ist das Notebook mit einem Notebook-Lock zu sichern. Das Gerät darf nicht im Auto von außen sichtbar oder offen im Hotelzimmer liegen bleiben.

Alle Computer (Notebooks und Arbeitsplatz-PCs) sowie alle mobilen Endgeräte (z. B. Smartphones, Tablets) müssen vollständig verschlüsselt sein. Die Einrichtung erfolgt durch die IT-Verantwortlichen; die Verschlüsselung darf nicht deaktiviert werden.

Notebooks und Tablets sind zusätzlich durch eine **Start-PIN** (Pre-Boot-Authentifizierung, mindestens 6 Ziffern) geschützt, die vor dem Start des Betriebssystems eingegeben werden muss. Ohne diese PIN entsperrt sich die Festplatte eines gestohlenen Geräts bis zur Anmeldemaske selbst. Die Start-PIN wird bei der Einrichtung festgelegt, ist persönlich geheim zu halten, darf nicht am Gerät oder in der Tasche notiert werden und ist von der Anmelde-PIN bzw. dem Passwort verschieden zu wählen. Stationäre Arbeitsplatz-PCs in verschlossenen Büroräumen benötigen keine Start-PIN. Die Wiederherstellungsschlüssel verwahren die IT-Verantwortlichen (siehe [Notfallplan](emergency_plan.md)); sie werden nur nach Rückfrage herausgegeben.

Alle Computer – Notebooks ebenso wie stationäre Arbeitsplatz-PCs – müssen nach spätestens 15 Minuten Inaktivität automatisch gesperrt werden; entsperrt werden dürfen sie nur durch Eingabe des Passworts. Smartphones und Tablets müssen durch einen Sperrcode (PIN oder Passwort) geschützt sein und sich ebenfalls automatisch sperren. Hilfsmittel, die die automatische Sperre verhindern, sind ausdrücklich verboten. Dazu zählen insbesondere sogenannte Mouse Jiggler sowie Programme oder Einstellungen mit derselben Wirkung.

Diebstahl, Verlust oder Beschädigung eines Geräts sind unverzüglich telefonisch den IT-Verantwortlichen zu melden.

Die Nutzung privater Cloud-Speicher für Unternehmensdaten ist untersagt. Die Nutzung privater mobiler Endgeräte für betriebliche Zwecke (auch als BYOD – *bring your own device* bezeichnet) ist grundsätzlich untersagt. Zur Sicherstellung der Einhaltung wird im Unternehmen ein regelmäßiger Netzwerkscan/eine regelmäßige Inventarisierung vorgenommen.

### 3.2 Netzwerkanschluss

Der Anschluss von Hardware an das Netzwerk ist nur mit vorheriger ausdrücklicher Genehmigung durch die IT-Verantwortlichen erlaubt. Es ist strengstens untersagt, selbstständig Hardware an das Netzwerk an- bzw. abzuschließen. Dies gilt auch und insbesondere für Notebooks von Gästen. Für diese ist, sofern vorhanden, das Gäste-WLAN zu nutzen.

## 4 Software

### 4.1 Anschaffungen von Software

Die Beschaffung jeglicher Software wird ausschließlich nach Freigabe durch den Vorgesetzten durch die IT-Verantwortlichen durchgeführt. Für den Einsatz der Software werden in allen Bereichen des Unternehmens entsprechende Software-Lizenzen benötigt. Das Unternehmen untersagt in jedem Fall die Verwendung von nicht durch obigen Beschaffungsprozess erworbener Software sowie von Software ohne gültige Lizenz.

### 4.2 Software-Installation

Die Mitarbeiter sind nicht mit einer Systemberechtigung zur Installation von Software auf den benutzten Endgeräten ausgestattet. In Ausnahmefällen kann ein solches Recht nach Freigabe durch den Vorgesetzten durch die IT-Verantwortlichen gewährt werden. In jedem Fall ist aber die Installation von Software nur nach ausdrücklicher Genehmigung gestattet.

Mitarbeiter mit lokalen Administratorrechten erhalten zwei getrennte Benutzerkonten: ein Administratorkonto, das ausschließlich für administrative Tätigkeiten (z. B. Software-Installationen) verwendet werden darf, und ein Standardkonto ohne Administratorrechte für die tägliche Arbeit. Die tägliche Arbeit – insbesondere E-Mail und Internet – mit dem Administratorkonto zu erledigen, ist untersagt.

Die Nutzung von Software (Starten von Anwendungen auch ohne Installation), die nicht durch die IT-Verantwortlichen geprüft und freigegeben wurde, ist verboten.

### 4.3 Updates

Betriebssysteme, Programme und Apps werden regelmäßig aktualisiert, da Updates Sicherheitslücken schließen. Die Installation erfolgt automatisch oder durch die IT-Verantwortlichen. Mitarbeiter dürfen Updates nicht dauerhaft verschieben oder blockieren. Fordert ein Gerät zum Neustart auf, ist dieser zeitnah durchzuführen, spätestens am Ende des Arbeitstages.

Geräte und Software, für die der Hersteller keine Sicherheitsupdates mehr bereitstellt (z. B. veraltete Betriebssysteme), dürfen nicht mehr eingesetzt werden.

Details zum Umgang mit Sicherheitslücken und Updates regelt das Dokument [Schwachstellen- und Patchmanagement](patch_management.md).

## 5 Passwörter und Benutzerkonten

**Persönliche Benutzerkonten**

Der Zugang zu allen IT-Systemen und Online-Diensten des Unternehmens ist durch Benutzerkonten mit Passwort geschützt. Jeder Mitarbeiter erhält ein eigenes, persönliches Benutzerkonto und ist für dessen sorgfältige Nutzung verantwortlich.

Die gemeinsame Nutzung von Zugangsdaten durch mehrere Personen ist untersagt. Das gilt auch für Webseiten, Online-Shops, Portale und sonstige externe Dienste: Jeder Mitarbeiter, der dort Zugriff benötigt, erhält ein eigenes Konto. So darf beispielsweise das Administratorkonto einer Webseite nicht von mehreren Mitarbeitern gemeinsam genutzt werden. Lässt ein Dienst technisch nur ein einziges Konto zu, entscheiden die IT-Verantwortlichen über eine Ausnahme und dokumentieren diese. Für IT-Dienstleister, technische Konten und Notfall-Administratorkonten gelten die Regeln im Leitfaden [Zugriffs- und Berechtigungsmanagement](iam_checklist.md).

Die Nutzung eines fremden Benutzerkontos ist untersagt. Für daraus entstehende Schäden ist in erster Linie verantwortlich, wer das fremde Konto unberechtigt nutzt. Der Inhaber des Kontos ist mitverantwortlich, wenn er sein Passwort weitergegeben oder grob fahrlässig zugänglich gemacht hat.

Wer feststellt oder vermutet, dass sein Passwort nicht mehr sicher ist, z. B. weil eine andere Person es kennt oder sein Konto benutzt hat, ändert das Passwort sofort und informiert die IT-Verantwortlichen. Wer dies unverzüglich meldet, dem entstehen daraus keine Nachteile.

**Firmen-E-Mail-Adresse und private Konten**

Die Firmen-E-Mail-Adresse darf ausschließlich für betriebliche Konten verwendet werden. Private Registrierungen und Bestellungen mit der Firmen-E-Mail-Adresse – z. B. bei eBay, privaten Online-Shop-Bestellungen, sozialen Netzwerken oder Streamingdiensten – sind untersagt. Umgekehrt dürfen betriebliche Konten nicht mit einer privaten E-Mail-Adresse angelegt werden.

**Anforderungen an Passwörter**

- Passwörter sind mindestens 12 Zeichen lang. Empfohlen wird eine Passphrase aus mehreren zufälligen Wörtern (z. B. „Wolke-Tasse-Fahrrad-Kompass“). Länge ist wichtiger als Sonderzeichen.
- Für jedes Konto und jeden Dienst wird ein eigenes Passwort verwendet. Ein Passwort darf nicht für mehrere Dienste und nicht für private Konten verwendet werden.
- Passwörter dürfen nicht aus leicht erratbaren Bestandteilen bestehen (z. B. Name, Geburtsdatum, Firmenname, „Sommer2026“) und nicht durch einfaches Hochzählen eines alten Passworts entstehen.
- Passwörter werden nicht regelmäßig gewechselt, sondern nur, wenn der Verdacht besteht, dass sie bekannt geworden sind. Dann ist der Wechsel sofort durchzuführen.
- Der Passwortmanager erzeugt für alle Konten, deren Passwort nicht auswendig gewusst werden muss, lange Zufallspasswörter.

**Umgang mit Passwörtern**

Passwörter sind geheim zu halten. Sie dürfen nicht an andere Personen weitergegeben und nicht so notiert werden, dass andere sie einsehen können (z. B. Zettel am Bildschirm, E-Mail, Textdatei). Passwörter und sonstige Zugangsdaten dürfen ausschließlich im von den IT-Verantwortlichen vorgegebenen Passwortmanager gespeichert werden.

Bei der Eingabe des Passworts ist darauf zu achten, dass niemand mitlesen kann. Ebenso ist darauf zu achten, wer auf den Bildschirm sehen kann, wenn vertrauliche Informationen bearbeitet werden – im Unternehmen und insbesondere unterwegs (bei Kunden, auf Workshops, Konferenzen, auf öffentlichen Plätzen etc.).

## 6 Eintritt, Wechsel und Austritt von Mitarbeitern

**Eintritt**

- Benutzerkonten und Geräte werden nach Freigabe durch den Vorgesetzten von den IT-Verantwortlichen eingerichtet.
- Jeder Mitarbeiter erhält nur die Zugriffsrechte, die er für seine Aufgaben benötigt.
- Neue Mitarbeiter werden vor Arbeitsbeginn in diese Richtlinie eingewiesen (siehe [Abschnitt 22](#22-schulung-und-sensibilisierung)).

**Wechsel der Aufgaben**

Ändern sich die Aufgaben eines Mitarbeiters, werden seine Zugriffsrechte angepasst. Nicht mehr benötigte Rechte werden entzogen.

**Jährliche Überprüfung der Zugriffsrechte**

Die IT-Verantwortlichen überprüfen gemeinsam mit den Vorgesetzten mindestens einmal jährlich alle Benutzerkonten und Zugriffsrechte, auch bei externen Diensten. Nicht mehr benötigte Rechte werden entzogen, nicht mehr benötigte Konten gelöscht. So wird verhindert, dass sich über die Jahre unbemerkt Rechte ansammeln (sogenannter Privilege Creep). Die Überprüfung wird dokumentiert.

**Austritt**

- Der Vorgesetzte informiert die IT-Verantwortlichen rechtzeitig über das Ausscheiden eines Mitarbeiters.
- Spätestens am letzten Arbeitstag werden alle Benutzerkonten gesperrt, auch bei externen Diensten.
- Geräte, Datenträger, Schlüssel, Zutrittskarten und Sicherheitstoken sind zurückzugeben; die Rückgabe wird dokumentiert.
- Zugangsdaten, die der Mitarbeiter im Rahmen einer genehmigten Ausnahme kannte (siehe [Abschnitt 5](#5-passwörter-und-benutzerkonten)), werden geändert.
- Betriebliche Daten verbleiben im Unternehmen und dürfen nicht mitgenommen werden.

## 7 Verlassen des Arbeitsplatzes und Clean Desk

**Bildschirm sperren**

Beim Verlassen des Arbeitsplatzes ist der Bildschirm immer zu sperren – auch bei kurzer Abwesenheit (z. B. Windows: Windows-Taste + L, macOS: Control + Befehl + Q).

Computer im Büro – Arbeitsplatz-PCs ebenso wie Notebooks, die im Büro verbleiben – werden bei Dienstschluss oder längerer Abwesenheit nicht heruntergefahren, sondern lediglich gesperrt und eingeschaltet gelassen, damit Datensicherungen und Updates außerhalb der Arbeitszeit durchgeführt werden können, sofern die IT-Verantwortlichen nichts anderes vorgeben.

Notebooks, die transportiert werden (z. B. ins Homeoffice oder auf Dienstreise), sind vorher herunterzufahren oder in den Ruhezustand zu versetzen. Ein lediglich gesperrtes oder im Energiesparmodus befindliches Gerät ist bei Verlust oder Diebstahl schlechter geschützt, da die Festplattenverschlüsselung dann bereits entsperrt ist.

**Aufgeräumter Arbeitsplatz (Clean Desk)**

Unberechtigte Personen (z. B. Reinigungspersonal, Besucher oder unbefugte Mitarbeiter) dürfen keinen Zugriff auf ausgedruckte Dokumente oder andere vertrauliche Informationen erhalten. Bei Dienstschluss und längerer Abwesenheit ist der Arbeitsplatz daher so zu hinterlassen, dass keine vertraulichen Informationen offen zugänglich sind. Das bedeutet insbesondere:

- Ausgedruckte Dokumente, Notizen und Akten mit vertraulichem Inhalt sind in einem versperrbaren Schrank oder Schreibtisch zu verwahren.
- Datenträger (z. B. USB-Sticks, externe Festplatten) und mobile Endgeräte sind wegzusperren oder mitzunehmen.
- Schlüssel, Zutrittskarten und Sicherheitstoken (z. B. für die Mehr-Faktor-Authentifizierung) dürfen nicht offen liegen gelassen werden.
- Vertrauliche Informationen auf Whiteboards und Flipcharts sind nach Gebrauch zu entfernen.
- Nicht mehr benötigte vertrauliche Dokumente sind sicher zu entsorgen (siehe [Abschnitt 18](#18-entsorgung-von-dokumenten-und-datenträgern)).

Diese Regeln gelten sinngemäß auch im Homeoffice.

**Sonstiges**

Netzwerkdrucker und -scanner dürfen nicht abgeschaltet werden. Für die Abwesenheitsnachricht gilt [Abschnitt 9](#9-internet-anwendungen-e-mail-web).

## 8 Zutritt und Besucher

- Büroräume sind außerhalb der Geschäftszeiten abzusperren.
- Besucher, Handwerker und externe Dienstleister dürfen sich nicht unbeaufsichtigt in Bereichen mit IT-Geräten oder vertraulichen Unterlagen aufhalten.
- Unbekannte Personen in den Firmenräumen sind freundlich anzusprechen.
- Externe Techniker (z. B. für die Wartung von Druckern oder Telefonanlagen) erhalten nur nach Ankündigung und Bestätigung durch die IT-Verantwortlichen Zugang zu Geräten.
- Netzwerkschränke, Server und Router sind verschlossen zu halten. Zugang haben nur die IT-Verantwortlichen und ausdrücklich berechtigte Personen.
- Schlüssel und Zutrittskarten dürfen nicht weitergegeben werden. Ein Verlust ist unverzüglich zu melden.

## 9 Internet-Anwendungen (E-Mail, Web)

Der Internetzugang und das E-Mail-System dürfen nur dienstlich genutzt werden; jegliche private Nutzung ist untersagt.

Es kann dennoch vorkommen, dass private E-Mails an die Firmen-Adresse geschickt werden (z. B. von Bekannten). Solche E-Mails sind wie private Briefpost zu behandeln: Stellt sich eine E-Mail beim Lesen durch Kollegen oder eine Vertretung als privat heraus, darf sie nicht weitergelesen werden und ist ausschließlich an den Empfänger weiterzugeben. Der Empfänger löscht private E-Mails unverzüglich und bittet den Absender, künftig seine private Adresse zu verwenden.

**Programme, Skripte und E-Mail-Anhänge**

Das Herunterladen und Ausführen von Programmen, Skripten und Makros aus dem Internet oder aus E-Mail-Anhängen ist untersagt. Dazu zählen insbesondere Dateien mit Endungen wie .exe, .msi, .bat, .cmd, .ps1, .vbs, .js, .jar, .scr und .lnk.

Auch Office-Dokumente (z. B. Word, Excel, PowerPoint) und PDF-Dateien können Schadsoftware enthalten. Werden solche Dokumente aus E-Mails oder dem Internet in der geschützten Ansicht geöffnet, dürfen die Schaltflächen „Bearbeitung aktivieren“ oder „Inhalt aktivieren“ erst nach telefonischer Rückfrage beim Absender angeklickt werden. Dasselbe gilt für Aufforderungen in PDF-Dateien, Inhalte freizugeben oder eingebettete Dateien und Links zu öffnen.

E-Mail-Anhänge mit unbekanntem oder unerwartetem Dateityp dürfen nicht geöffnet werden. Besondere Vorsicht ist bei Archiven (z. B. .zip, .rar, .iso) und bei doppelten Dateiendungen geboten (z. B. „Rechnung.pdf.exe“). Bestehen Zweifel, ob ein Anhang echt ist, ist beim Absender telefonisch nachzufragen – unter einer bekannten Telefonnummer, nicht unter einer in der E-Mail angegebenen. Keinesfalls darf zur Rückfrage auf die E-Mail geantwortet werden. Ergänzend gilt [Abschnitt 16.3](#163-e-mail-nutzung).

**Versand vertraulicher Dokumente**

Dokumente mit vertraulichem Inhalt dürfen per E-Mail ausschließlich verschlüsselt versendet werden (z. B. als verschlüsselte E-Mail oder als verschlüsseltes, passwortgeschütztes Archiv). Das Passwort ist dem Empfänger auf einem anderen Weg mitzuteilen, z. B. telefonisch oder per SMS – niemals in derselben E-Mail.

E-Mails, für die aufgrund ihres Inhalts gesetzliche Aufbewahrungsfristen gelten, müssen für eben diesen Zeitraum gespeichert werden (siehe [Abschnitt 14](#14-e-mail-archivierung)).

**Abwesenheitsnachricht**

Bei jeder Abwesenheit von mehr als einem Arbeitstag (z. B. Urlaub, Krankheit, Dienstreise) ist eine Abwesenheitsnachricht in der E-Mail-Anwendung verpflichtend. Kann der Mitarbeiter sie nicht selbst einrichten (z. B. bei plötzlicher Krankheit), veranlasst der Vorgesetzte die Einrichtung durch die IT-Verantwortlichen. Die Abwesenheitsnachricht enthält den Zeitraum der Abwesenheit und eine Vertretung bzw. eine allgemeine Kontaktadresse des Unternehmens. Weitere Details wie Grund oder Ort der Abwesenheit und private Kontaktdaten werden nicht angegeben.

 Bei längerer Abwesenheit sowie bei Ausscheiden eines Mitarbeiters ist das Unternehmen berechtigt, eine Weiterleitung von E-Mails bei Abwesenheit und/oder einen Zugriff auf empfangene bzw. versandte betriebliche E-Mails einzurichten, wenn dies für betriebliche Zwecke erforderlich ist und eine Abwesenheitsmitteilung nicht ausreicht. Der Mitarbeiter muss damit rechnen, dass dadurch auch private E-Mails versehentlich gelesen werden können. Mit Beendigung des Beschäftigungsverhältnisses steht die E-Mail-Adresse des jeweiligen Mitarbeiters nicht mehr für diesen zur weiteren Nutzung zur Verfügung. Die Mitarbeiter sind angehalten, ihre außerbetrieblichen Kommunikationspartner über diesen Umstand zu informieren.

### 9.1 Abwehr von Schadprogrammen (Firewall/Virenschutz)

Auf jedem Endgerät muss eine Abwehr von Schadprogrammen (z. B. durch Firewall und/oder Virenschutz) sichergestellt werden. Es ist untersagt, installierte Abwehr-Tools zu deaktivieren oder zu deinstallieren. Bei jedem Virenverdacht auf dem Datenbestand sind sofort die IT-Verantwortlichen zu verständigen. Der Versuch, das Virus selbst zu löschen, ist zu unterlassen. Es ist strengstens untersagt, Viren selbst zu generieren oder bewusst weiterzuleiten.

Der Mitarbeiter stimmt dem Betrieb von Firewalls, Virensuchprogrammen sowie Filtern zur Abwehr von Spam-Mails und anderen unerwünschten Inhalten auf den IT-Systemen ausdrücklich zu. Er stimmt ferner der aus technischen Gründen erforderlichen Überprüfung von Logfiles durch die IT-Verantwortlichen zu. Der Mitarbeiter wird ausdrücklich darauf hingewiesen und stimmt zu, dass im Falle eines Missbrauches der vom Unternehmen seinen Mitarbeitern zur Verfügung gestellten Telekommunikationsinfrastruktur durch Aufzeichnungen des Datenverkehrs die Identität des verantwortlichen Mitarbeiters ermittelt werden kann.

### 9.2 Nutzungsrichtlinien

Alle IT-Systeme (inklusive Computer und Software) sind Eigentum des Unternehmens und für betriebliche Zwecke zu nutzen. Mitarbeiter repräsentieren das Unternehmen auch im Internet; ein verantwortungsvolles und professionelles Auftreten wird vorausgesetzt.

Zugriffe über das Firmennetzwerk können dem Unternehmen zugeordnet werden. Es darf kein rechtswidriges Material abgerufen, gespeichert oder weitergeleitet werden. Unseriöse Webseiten sind zu meiden, da über sie häufig Schadsoftware verbreitet wird.

Beiträge in sozialen Netzwerken, Foren, Bewertungsportalen und Online-Communities sind öffentlich und dauerhaft auffindbar. Interne oder vertrauliche Informationen über das Unternehmen, Kunden, Projekte oder Abläufe dürfen dort nicht veröffentlicht werden. Im Namen des Unternehmens dürfen nur dazu berechtigte Personen auftreten.

Bei der Verwendung von Inhalten aus dem Internet (z. B. Texte, Bilder, Software) sind Urheber- und Lizenzrechte zu beachten.

## 10 Künstliche Intelligenz (KI)

KI-Anwendungen (z. B. Chatbots, Textgeneratoren, Übersetzungs- oder Transkriptionsdienste) können die Arbeit erleichtern. Eingegebene Daten werden jedoch häufig beim Anbieter gespeichert und können zum Training der KI verwendet werden. Daher gilt:

- Es dürfen nur KI-Anwendungen genutzt werden, die von den IT-Verantwortlichen freigegeben wurden, und nur mit einem Firmenkonto.
- Vertrauliche Informationen dürfen nicht in KI-Anwendungen eingegeben oder hochgeladen werden, es sei denn, die Anwendung wurde von den IT-Verantwortlichen ausdrücklich dafür freigegeben.
- KI-Ergebnisse können fehlerhaft oder erfunden sein. Sie sind vor der Verwendung zu prüfen; die Verantwortung für das Ergebnis trägt der Mitarbeiter.
- KI-Werkzeuge, die automatisch E-Mails, Dokumente oder Besprechungen mitlesen oder aufzeichnen (z. B. Browser-Erweiterungen oder Besprechungsassistenten), dürfen nur nach Freigabe durch die IT-Verantwortlichen eingesetzt werden.

## 11 Messenger, Videokonferenzen und Dateifreigaben

- Für die betriebliche Kommunikation und den Austausch von Dateien dürfen nur die von den IT-Verantwortlichen freigegebenen Anwendungen genutzt werden.
- Vertrauliche Informationen dürfen nicht über private Messenger-Konten oder private Gruppen ausgetauscht werden.
- Freigabelinks für Dateien sind auf bestimmte Personen zu beschränken und möglichst zu befristen. Freigaben für „jeden mit dem Link“ sind für vertrauliche Informationen nicht zulässig.
- In Videokonferenzen ist darauf zu achten, dass im Hintergrund keine vertraulichen Informationen sichtbar sind. Bei der Bildschirmfreigabe ist nach Möglichkeit nur das benötigte Fenster freizugeben.
- Besprechungen dürfen nur mit Zustimmung aller Teilnehmer aufgezeichnet werden.
- Einladungen zu Besprechungen von unbekannten Absendern sind wie verdächtige E-Mails zu behandeln (siehe [Abschnitt 16.3](#163-e-mail-nutzung)).

## 12 Datenträger/Übertragungsmedien

Für den Austausch von Daten dürfen nur die von den IT-Verantwortlichen freigegebenen Speicher- und Übertragungsmedien verwendet werden. Der Einsatz von externen physischen Datenträgern und von Übertragungsmechanismen (wie z. B. Bluetooth, WLAN etc.) hat mit äußerster Sorgfalt zu erfolgen. Gefundene, zugesendete oder geschenkte Datenträger (z. B. USB-Sticks, Speicherkarten, externe Festplatten) dürfen keinesfalls an ein Gerät des Unternehmens angeschlossen werden, bevor sie von den IT-Verantwortlichen geprüft wurden – auch nicht „nur kurz zum Nachsehen“. Vertrauliche Informationen dürfen ausschließlich verschlüsselt gespeichert und übertragen werden. Der Mitarbeiter ist für die Sicherheit dieser Daten alleine verantwortlich. Das Unternehmen behält es sich vor, Datenträger und/oder Übertragungsmedien zu sperren. Das Übertragen und Speichern von firmenrelevanten Informationen auf systemfremde Hardware – dazu zählen auch private PCs oder Notebooks – ist untersagt. Dies gilt auch für das Versenden von firmenrelevanten Informationen auf einen eigenen, privaten E-Mail-Account.

## 13 Datenspeicherung/Datensicherung

Firmenrelevante Informationen sind ausschließlich an den von den IT-Verantwortlichen vorgegebenen Speicherorten abzulegen. Je nach Ausstattung des Unternehmens und dessen Strategie zur Datensicherung sind das:

- **Netzlaufwerk:** Dateien werden auf dem zugewiesenen Netzlaufwerk gespeichert und dort automatisch gesichert.
- **Firmen-Cloud:** Dateien werden im vom Unternehmen bereitgestellten Cloud-Speicher gespeichert und dort automatisch gesichert.
- **Lokale Speicherung mit zentraler Datensicherung:** Dateien dürfen lokal auf dem Gerät gespeichert werden, sofern das Gerät von den IT-Verantwortlichen in die automatische Datensicherung eingebunden ist. Notebooks sind dazu regelmäßig mit dem Firmennetzwerk zu verbinden.

Für alle anderen Speicherorte (z. B. lokale Festplatten ohne Datensicherung, USB-Sticks) kann die Sicherheit der Daten nicht gewährleistet werden; sie dürfen nicht für firmenrelevante Informationen genutzt werden. Ausgenommen sind vorübergehende Kopien, z. B. für eine Präsentation beim Kunden.

Die automatische Datensicherung darf nicht deaktiviert oder behindert werden. Private Informationen dürfen nicht auf Hardware oder Speicherorten des Unternehmens gespeichert werden.

Die Datensicherung folgt der **3-2-1-1-0-Regel**:

- **3** Kopien der Daten (die Originaldaten und zwei Sicherungen),
- auf **2** unterschiedlichen Speichermedien bzw. Systemen,
- davon **1** Kopie an einem anderen Standort (z. B. Rechenzentrum oder Cloud-Speicher),
- davon **1** Kopie offline oder unveränderbar (z. B. getrennter Datenträger oder Speicher mit Löschschutz), sodass sie auch bei einem Hackerangriff nicht verschlüsselt oder gelöscht werden kann,
- **0** Fehler bei der Prüfung: Sicherungen werden überwacht und die Wiederherstellung wird regelmäßig getestet.

Die IT-Verantwortlichen testen mindestens alle sechs Monate, ob sich Daten aus der Datensicherung vollständig wiederherstellen lassen. Der Test wird dokumentiert. Eine Datensicherung, deren Wiederherstellung nie geprüft wurde, bietet keine verlässliche Sicherheit.

Umfang, Häufigkeit und Ablauf der Datensicherung regelt das [Datensicherungskonzept](backup_concept.md).

## 14 E-Mail-Archivierung

Sofern ein E-Mail-Archivsystem eingesetzt wird, werden E-Mails der Mailbox aus technischen und rechtlichen Gründen automatisch nach Erreichen eines definierten Alters in das Archivsystem übernommen.

Geschäftsbriefe, Rechnungen und sonstige aufbewahrungspflichtige Unterlagen, die per E-Mail empfangen oder versendet werden, sind für die Dauer der gesetzlichen Aufbewahrungsfristen unveränderbar aufzubewahren. Die IT-Verantwortlichen stellen gemeinsam mit der Geschäftsführung bzw. der Steuerberatung sicher, dass die geltenden Fristen eingehalten werden. Nach Ablauf der Fristen werden die Daten gelöscht, sofern keine anderen Gründe für eine Aufbewahrung bestehen.

## 15 Homeoffice und Fernzugriff (VPN)

Homeoffice und Arbeiten von unterwegs sind ausschließlich mit Geräten des Unternehmens erlaubt. Private Geräte dürfen dafür nicht verwendet werden (siehe [Abschnitt 3.1](#31-computer-und-mobile-endgeräte)).

Der Zugriff auf das Firmennetzwerk von außen erfolgt ausschließlich über ein VPN (Virtual Private Network) oder eine gleichwertige, von den IT-Verantwortlichen freigegebene Technologie (z. B. Zero-Trust-Zugang). Ein VPN baut eine verschlüsselte Verbindung zwischen dem Gerät und dem Firmennetzwerk auf. Dadurch können übertragene Daten weder mitgelesen noch verändert werden – auch nicht in unsicheren Netzwerken wie dem Heim-WLAN, einem Hotel-WLAN oder öffentlichen Hotspots. Gleichzeitig stellt es sicher, dass nur berechtigte Benutzer und Geräte auf interne Systeme zugreifen können, ohne dass diese offen aus dem Internet erreichbar sein müssen.

Der Fernzugriff wird nach Freigabe durch den Vorgesetzten von den IT-Verantwortlichen eingerichtet und darf nicht umgangen oder deaktiviert werden.

**Dauerhafte VPN-Verbindung bei Notebooks:** Auf Notebooks des Unternehmens ist das VPN so eingerichtet, dass es sich beim Einschalten automatisch verbindet und dauerhaft verbunden bleibt – im Büro, im Homeoffice und unterwegs. Nur so erreichen die Sicherheitsmeldungen des Geräts (Überwachung, Virenschutz, Inventar) jederzeit die Sicherheitsüberwachung des Unternehmens; ein Notebook ohne VPN ist außerhalb des Büros für die Überwachung unsichtbar, gerade dann, wenn es am stärksten gefährdet ist. Mitarbeiter dürfen die Verbindung nicht trennen oder abschalten. Kann das VPN keine Verbindung aufbauen (z. B. in einem Hotel-WLAN mit Anmeldeseite), ist das Notebook nur so lange ohne VPN zu verwenden, wie es für die Anmeldung am WLAN nötig ist; bleibt das VPN länger getrennt, sind die IT-Verantwortlichen zu informieren. Notebooks, die über längere Zeit keine Meldungen senden, werden von den IT-Verantwortlichen geprüft.

## 16 Schutzmaßnahmen

### 16.1 Videounterstützte Überwachung

Sofern das Unternehmen zur besseren Absicherung der Infrastruktur in definierten Unternehmensbereichen ein videounterstütztes Überwachungssystem einsetzt, werden zur Auswertung der Daten technische und infrastrukturelle Vorkehrungen getroffen. Die Wahl der Aufstellungsplätze erfolgt unter Berücksichtigung der Datenschutzrichtlinie. Der Mitarbeiter stimmt der videounterstützten Überwachung in diesem Fall ausdrücklich zu.

### 16.2 Mehr-Faktor-Authentifizierung (MFA)

Bei der Mehr-Faktor-Authentifizierung wird zusätzlich zum Passwort ein zweiter Nachweis verlangt, z. B. ein Code aus einer Authenticator-App oder ein Sicherheitsschlüssel. Selbst wenn ein Passwort gestohlen wird, kann sich damit allein niemand anmelden.

MFA ist verpflichtend für:

- alle Fernzugriffe auf das Firmennetzwerk (z. B. VPN, Zero-Trust-Zugang, Fernwartung)
- alle Administratorkonten
- alle Mitarbeiterkonten bei Online- und Cloud-Diensten des Unternehmens (z. B. E-Mail, Firmen-Cloud)
- den Passwortmanager
- Online-Banking und Zahlungsdienste
- die Verwaltung von Webseite, Domain und Online-Shop
- alle Dienste, die besonders schützenswerte Daten enthalten (siehe [Abschnitt 2](#2-sicherer-umgang-mit-personenbezogenen-daten))

Darüber hinaus ist MFA bei jedem betrieblich genutzten Dienst zu aktivieren, der sie anbietet. SMS-Codes sind nur zulässig, wenn der Dienst kein anderes Verfahren unterstützt.

MFA-Anfragen, die nicht selbst ausgelöst wurden, sind immer abzulehnen und den IT-Verantwortlichen zu melden – sie sind ein Hinweis darauf, dass jemand das Passwort kennt.

### 16.3 E-Mail-Nutzung

Der Mitarbeiter ist verpflichtet, eingehende E-Mails mit äußerster Sorgfalt zu prüfen. E-Mails, die in Bezug auf Absender, Betreffzeile und/oder Dateianhang verdächtig erscheinen, sind unverzüglich den IT-Verantwortlichen zu melden und anschließend zu löschen. Die Meldung erfolgt:

- vorzugsweise über die Melde-Schaltfläche im E-Mail-Programm (z. B. „Phishing melden“), sofern die IT-Verantwortlichen diese eingerichtet haben,
- andernfalls durch Weiterleiten **als Anlage** an die IT-Verantwortlichen mit dem Hinweis auf Spam/Phishing/Virus. Beim normalen Weiterleiten gehen technische Informationen verloren, die für die Prüfung benötigt werden.

Keinesfalls darf ein verdächtiger Anhang oder Link vom Mitarbeiter selbst geöffnet werden.

### 16.4 Social Engineering/CEO Fraud

Beim Social Engineering versuchen Betrüger, Mitarbeiter durch Täuschung zu Handlungen zu bewegen – etwa zu Zahlungen, zur Herausgabe vertraulicher Informationen oder Zugangsdaten. Beim CEO Fraud geben sie sich als Geschäftsführung, Vorgesetzte, Kollegen, Lieferanten, Banken oder IT-Dienstleister aus. Der Kontakt erfolgt per E-Mail, Telefon, SMS oder Messenger; zunehmend werden auch gefälschte Stimmen und Videos eingesetzt, die täuschend echt wirken.

**Typische Warnsignale**

- Zeitdruck oder Dringlichkeit („muss heute noch raus“)
- Aufforderung zur Geheimhaltung („sprechen Sie mit niemandem darüber“)
- ungewöhnliche Zahlungen, neue oder geänderte Bankverbindungen
- Berufung auf Autorität („Anweisung der Geschäftsführung“)
- Abfrage von Passwörtern, MFA-Codes oder die Bitte um Fernzugriff auf den Computer
- ungewöhnliche Absenderadressen, Telefonnummern oder Formulierungen

**Rückfrage vor Zahlungen und sensiblen Vorgängen**

Zahlungen, Änderungen von Bankverbindungen, die Herausgabe vertraulicher Informationen und vergleichbare Vorgänge, die auf einer Anfrage per E-Mail, Telefon, SMS oder Messenger beruhen, dürfen erst nach telefonischer Rückfrage durchgeführt oder freigegeben werden. Dabei gilt:

- Der Mitarbeiter ruft selbst an – unter einer bekannten Telefonnummer (z. B. aus dem internen Telefonverzeichnis, dem Vertrag oder den Stammdaten), nie unter einer Nummer aus der Anfrage.
- Die Rückfrage erfolgt nicht per E-Mail – auch keine Antwort auf die ursprüngliche Nachricht.
- Ein angebotener Rückruf oder ein Weiterverbinden durch den Anrufer ist keine gültige Rückfrage.
- Erfolgt die Anfrage telefonisch, ist das Gespräch zu beenden und die Rückfrage wie beschrieben selbst durchzuführen.

Mit künstlicher Intelligenz lassen sich Stimmen und sogar Videoanrufe heute mit wenig Aufwand täuschend echt nachahmen – oft genügt dafür eine kurze Tonaufnahme, etwa aus einem Video im Internet. Ein Anruf oder Videocall, in dem scheinbar die Geschäftsführung spricht, ist daher kein Beweis mehr dafür, dass sie es tatsächlich ist. Auch Absenderadressen und angezeigte Telefonnummern lassen sich fälschen. Verlässlich ist nur ein Anruf, den der Mitarbeiter selbst unter einer bekannten Nummer startet: So erreicht er die echte Person und nicht den Betrüger.

Diese Regel gilt ausnahmslos – auch dann, wenn die Anfrage scheinbar von der Geschäftsführung kommt oder als besonders dringend dargestellt wird. Niemand wird dafür kritisiert, dass er eine Zahlung zur Überprüfung zurückhält.

**Weitere Regeln**

- Firmeninterne Prozesse (z. B. Freigaben nach dem Vier-Augen-Prinzip) dürfen nicht umgangen werden, auch nicht auf Anweisung von Vorgesetzten oder Kollegen.
- Passwörter und MFA-Codes werden niemals weitergegeben – auch nicht an die IT-Verantwortlichen. Seriöse IT-Dienstleister fragen nie danach.
- Fernzugriff auf den eigenen Computer darf nur den bekannten IT-Verantwortlichen gewährt werden, und nur, wenn der Mitarbeiter den Kontakt selbst aufgenommen hat.
- Informationen über das Unternehmen (z. B. Zuständigkeiten, interne Abläufe, Gründe für Abwesenheiten) sind auch in sozialen Netzwerken und am Telefon zurückhaltend weiterzugeben. Die Angabe des Abwesenheitszeitraums in der Abwesenheitsnachricht ist zulässig (siehe [Abschnitt 9](#9-internet-anwendungen-e-mail-web)).

Verdächtige Anfragen sind unverzüglich dem Vorgesetzten und den IT-Verantwortlichen zu melden (siehe [Abschnitt 23](#23-meldung-von-sicherheitsvorfällen-und-fehlerkultur)).

### 16.5 Protokollierung und Schwachstellenscans

Um Angriffe und technische Störungen frühzeitig zu erkennen, setzt das Unternehmen folgende Maßnahmen ein. Die Mitarbeiter werden hiermit darüber informiert.

**Zentrale Protokollierung**

- Sicherheitsrelevante Ereignisse der IT-Systeme werden zentral gespeichert und automatisch ausgewertet. Dazu zählen z. B. An- und Abmeldungen, fehlgeschlagene Anmeldeversuche, Änderungen an Benutzerkonten und Berechtigungen, Meldungen von Firewall und Virenschutz sowie Zugriffe aus dem Internet.
- Zweck ist ausschließlich die Gewährleistung der Informationssicherheit: das Erkennen und Aufklären von Angriffen, Missbrauch und Störungen. Eine Leistungs- oder Verhaltenskontrolle der Mitarbeiter findet nicht statt.
- Auf die Protokolldaten haben nur die IT-Verantwortlichen Zugriff. Die Protokolldaten verbleiben im Unternehmen; an externe Stellen werden ausschließlich Alarmmeldungen übermittelt.
- Eine Auswertung bezogen auf einzelne Mitarbeiter erfolgt nur bei einem konkreten Verdacht auf einen Sicherheitsvorfall oder Missbrauch und nur im notwendigen Umfang.
- Protokolldaten werden nur so lange gespeichert, wie es für diesen Zweck erforderlich ist, und danach automatisch gelöscht.

**Schwachstellenscans**

- Die IT-Verantwortlichen prüfen die IT-Systeme und Netzwerkgeräte des Unternehmens regelmäßig automatisiert auf bekannte Sicherheitslücken und Fehlkonfigurationen.
- Die Scans erfassen technische Merkmale der Geräte (z. B. Betriebssystem, installierte Software, offene Netzwerkdienste), nicht aber Inhalte oder die Tätigkeit der Mitarbeiter.
- Scans und Sicherheitssoftware dürfen nicht behindert oder umgangen werden.

Näheres regelt das Dokument [Schwachstellen- und Patchmanagement](patch_management.md).

## 17 Drucken und Einscannen von Dokumenten

Der Mitarbeiter ist verpflichtet, jederzeit den korrekten Drucker zu verwenden und ausgedruckte vertrauliche Informationen umgehend aus dem Drucker zu entfernen. Darüber hinaus sollte sparsam und gewissenhaft beim Ausdrucken vorgegangen werden.

## 18 Entsorgung von Dokumenten und Datenträgern

Nicht mehr benötigte Dokumente mit betrieblichen oder personenbezogenen Informationen sind mit einem Aktenvernichter zu schreddern oder in einem dafür vorgesehenen Datenschutzbehälter zu entsorgen. Eine Entsorgung im Papiermüll ist nicht zulässig.

Datenträger (z. B. USB-Sticks, Festplatten, SD-Karten, CDs/DVDs) und ausgemusterte Geräte (z. B. Computer, Smartphones, Drucker und Kopierer mit internem Speicher) sind den IT-Verantwortlichen zu übergeben. Diese sorgen für die sichere Löschung bzw. Vernichtung. Eine eigenständige Entsorgung ist untersagt.

## 19 Produktionsaufzeichnungen

Die Mitarbeiter in den Entwicklungs- und Produktionsstätten werden in Kenntnis gesetzt und stimmen hiermit ausdrücklich zu, dass, insbesondere zum Zwecke der Qualitätssicherung und zum Zwecke der technologischen und innovativen Entwicklung des Unternehmens, unterschiedliche Auswertungen in digitaler Form, z. B. Messdaten von Produktionsmaschinen, regelmäßig durchgeführt werden.

## 20 Auditierung/Überprüfung

Alle Mitarbeiter werden darauf hingewiesen und stimmen zu, dass alle Systeme elektronisch auf die Einhaltung der oben angeführten Regeln hin überprüft werden können. Unregelmäßige Stichproben können unangekündigt im Auftrag der Geschäftsleitung durchgeführt werden.

## 21 Anwendung auf Mobiltelefone

Die Vorschriften dieser Richtlinie gelten – soweit anwendbar – auch für mobile Geräte, die das Unternehmen dem Mitarbeiter zur Verfügung stellt, insbesondere für Mobiltelefone. Sofern sich der Mitarbeiter im Ausland aufhält, ist er verpflichtet, rechtzeitig vor Abreise von den IT-Verantwortlichen passende Pakete freischalten zu lassen. Bei Verlust bzw. Diebstahl des Mobiltelefons sind unverzüglich die IT-Verantwortlichen zu verständigen, damit das Mobiltelefon gesperrt werden kann. Die private Nutzung von Mobiltelefonen des Unternehmens ist untersagt. Der Mitarbeiter stimmt ausdrücklich der regelmäßigen Protokollierung von Anruflisten zu.

## 22 Schulung und Sensibilisierung

- Neue Mitarbeiter werden vor Arbeitsbeginn in diese Richtlinie eingewiesen.
- Alle Mitarbeiter nehmen mindestens einmal jährlich an einer Schulung zur Informationssicherheit teil (z. B. zu Phishing, Social Engineering und aktuellen Betrugsmaschen). Die Teilnahme ist verpflichtend und gilt als Arbeitszeit.
- Das Unternehmen kann unangekündigte Übungen durchführen, z. B. simulierte Phishing-E-Mails. Sie dienen dem Lernen; für einzelne Mitarbeiter entstehen daraus keine Nachteile.
- Fragen zur Informationssicherheit können jederzeit an die IT-Verantwortlichen gerichtet werden.

## 23 Meldung von Sicherheitsvorfällen und Fehlerkultur

Fehler können jedem passieren – auch bei größter Sorgfalt. Ein falscher Klick auf einen Link, ein geöffneter Anhang oder ein verlorenes Gerät ist kein Grund zur Scham. Entscheidend ist, dass solche Vorfälle sofort gemeldet werden: Je früher die IT-Verantwortlichen Bescheid wissen, desto eher lässt sich ein Schaden verhindern oder begrenzen.

Meldungen erfolgen möglichst telefonisch; die Kontaktdaten stehen unter [Wichtige Kontakte](#wichtige-kontakte) am Anfang dieser Richtlinie.

Den IT-Verantwortlichen unverzüglich zu melden sind insbesondere:

- ein angeklickter verdächtiger Link oder ein geöffneter verdächtiger Anhang
- die Eingabe von Zugangsdaten auf einer verdächtigen Webseite
- ungewöhnliches Verhalten eines Geräts (z. B. unerwartete Warnmeldungen, verschwundene oder nicht mehr lesbare Dateien)
- Verlust oder Diebstahl von Geräten oder Datenträgern
- versehentlich an falsche Empfänger versendete E-Mails oder Dokumente
- der Verdacht, dass eine andere Person ein Passwort kennt
- beobachtete Sicherheitslücken oder Verstöße gegen diese Richtlinie

Bei Verdacht auf Schadsoftware ist das betroffene Gerät sofort vom Netzwerk zu trennen (Netzwerkkabel ziehen, WLAN ausschalten), aber nicht herunterzufahren. Weitere Schritte sind nicht selbst zu unternehmen, sondern den IT-Verantwortlichen zu überlassen. Schwerwiegende Vorfälle werden nach dem [Notfallplan](emergency_plan.md) behandelt.

Wer einen Fehler oder Vorfall unverzüglich und ehrlich meldet, hat keine Nachteile zu befürchten – das gilt ausdrücklich auch für eigene Fehler. Gemeldete Vorfälle dienen dazu, aus ihnen zu lernen und die Sicherheit zu verbessern, nicht dazu, Schuldige zu suchen.

Im Zweifel gilt: lieber einmal zu viel melden als einmal zu wenig. Niemand muss selbst beurteilen, ob ein Vorfall „schlimm genug“ für eine Meldung ist.

## 24 Folgen des Zuwiderhandelns

Die Einhaltung dieser Richtlinie wird überprüft und kontrolliert, um das Unternehmen vor strafrechtlicher Verfolgung und Schaden zu schützen. Wird ein Verstoß eines Mitarbeiters gegen diese Richtlinien festgestellt, so kann der Zugang zu den zur Verfügung gestellten Systemen ohne Vorankündigung durch die IT-Verantwortlichen gesperrt werden. Im Zuge dieser Maßnahme werden sowohl der Mitarbeiter als auch der Vorgesetzte umgehend davon in Kenntnis gesetzt. Eine Sperre kann nur in Abstimmung mit dem Vorgesetzten aufgehoben werden. Bei vorsätzlichen oder grob fahrlässigen Verstößen hat der Mitarbeiter außerdem mit entsprechenden dienstrechtlichen Folgen zu rechnen. Unabsichtliche Fehler, die unverzüglich gemeldet werden, sind davon ausgenommen (siehe [Abschnitt 23](#23-meldung-von-sicherheitsvorfällen-und-fehlerkultur)).

---

## Bestätigung der Kenntnisnahme

Ich habe die Informationssicherheits-Richtlinie gelesen und verstanden und verpflichte mich, sie einzuhalten.

Name: ______________________________

Datum: ______________________________

Unterschrift: ______________________________