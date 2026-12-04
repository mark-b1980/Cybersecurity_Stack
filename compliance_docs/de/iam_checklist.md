# Zugriffs- und Berechtigungsmanagement

*(Funktions-)Bezeichnungen, die in der männlichen Form genannt werden, beziehen sich auf weibliche und männliche Personen gleichermaßen.*

Dieser Leitfaden ergänzt die [Informationssicherheits-Richtlinie](Informationssicherheits-Richtlinie.md) und richtet sich an die IT-Verantwortlichen, die Geschäftsführung und alle Vorgesetzten, die über Zugriffsrechte entscheiden.

Ziel ist es, Zugriffe auf Dateien und Programme auf das erforderliche Ausmaß zu beschränken. Die Zugriffsrechte auf Anwendungen und Dateisysteme sind geregelt. Die vergebenen Berechtigungen stellen sicher, dass nur Personen zugreifen können, die diesen Zugriff für ihre Tätigkeit benötigen, und sie sind auf das notwendige Ausmaß begrenzt.

**Grundsätze**

- **Need-to-know-Prinzip (Erforderlichkeitsprinzip):** Jeder erhält nur Zugriff auf die Informationen, die er für seine Aufgaben benötigt.
- **Least-Privilege-Prinzip (Prinzip der geringsten Berechtigungen):** Jeder erhält nur die Rechte, die er für seine Aufgaben benötigt – z. B. Lesen statt Ändern, Benutzer statt Administrator.
- **Eine Person, ein Konto:** Jedes Benutzerkonto ist genau einer Person zugeordnet. Geteilte Konten sind nicht zulässig.
- **Trennung von Administration und täglicher Arbeit:** Administrative Tätigkeiten erfolgen ausschließlich mit eigenen Administratorkonten.
- **Regelmäßige Überprüfung:** Berechtigungen werden regelmäßig überprüft und nicht mehr benötigte Rechte entzogen.

---

## Inhalt

1. [Benutzerverwaltung](#1-benutzerverwaltung)
2. [Einrichtung und Löschung von Benutzerkonten](#2-einrichtung-und-löschung-von-benutzerkonten)
3. [Vergabe, Änderung und Entzug von Berechtigungen](#3-vergabe-änderung-und-entzug-von-berechtigungen)
4. [Dokumentation und regelmäßige Überprüfung](#4-dokumentation-und-regelmäßige-überprüfung)
5. [Externe Personen und Dienstleister](#5-externe-personen-und-dienstleister)
6. [Personelle Veränderungen](#6-personelle-veränderungen)

---

## 1 Benutzerverwaltung

Die Verwaltung von Benutzern ist ein kritischer Bereich. Es ist genau zu regeln, wer auf welche Daten zugreifen darf und wer berechtigt ist, sie zu verändern oder zu löschen.

- Benutzerkonten und Berechtigungen werden ausschließlich von den IT-Verantwortlichen eingerichtet, geändert und gelöscht.
- Die Personen, die Benutzerkonten verwalten, sind dafür geschult und halten sich nachweislich an die festgelegten Regeln.
- Das Einrichten, Ändern und Löschen von Benutzerkonten und Berechtigungen wird nachvollziehbar und manipulationssicher protokolliert.
- Auf personenbezogene Daten dürfen ausschließlich berechtigte Personen zugreifen.

## 2 Einrichtung und Löschung von Benutzerkonten

- Es ist schriftlich geregelt, wie Benutzerkonten und Benutzergruppen eingerichtet und gelöscht werden (wer beantragt, wer gibt frei, wer richtet ein).
- Jedes Benutzerkonto ist eindeutig einer Person zugeordnet. Geteilte Konten sind nicht zulässig; technisch unvermeidbare Ausnahmen werden von den IT-Verantwortlichen genehmigt und dokumentiert (siehe [Informationssicherheits-Richtlinie, Abschnitt 5](Informationssicherheits-Richtlinie.md#5-passwörter-und-benutzerkonten)).
- Benutzerkonten, die längere Zeit nicht genutzt wurden (z. B. 90 Tage), werden deaktiviert.
- Benutzerkonten und Benutzergruppen werden ausschließlich über eigene Administratorkonten eingerichtet und gelöscht.
- Mitarbeiter mit Administratorrechten erhalten ein separates Administratorkonto und arbeiten im Alltag mit einem Standardkonto (siehe [Informationssicherheits-Richtlinie, Abschnitt 4.2](Informationssicherheits-Richtlinie.md#42-software-installation)).
- Nicht benötigte Benutzerkonten – z. B. voreingestellte Gastkonten oder Standard-Administratorkonten von Geräten und Programmen – werden nach Möglichkeit gelöscht, andernfalls deaktiviert. Lässt sich ein voreingestelltes Konto technisch weder löschen noch deaktivieren, wird zumindest das voreingestellte Passwort durch ein sicheres, individuelles Passwort ersetzt.

## 3 Vergabe, Änderung und Entzug von Berechtigungen

- Benutzerkonten und Berechtigungen werden ausschließlich nach tatsächlichem Bedarf für die Aufgabenerfüllung vergeben (Need-to-know- und Least-Privilege-Prinzip).
- Es ist festgelegt, welche Zugriffsrechte welche Funktion bzw. Rolle im Unternehmen erhält. Berechtigungen werden möglichst über Rollen oder Gruppen vergeben, nicht einzeln pro Person.
- Berechtigungen werden vom Vorgesetzten beantragt bzw. freigegeben und von den IT-Verantwortlichen eingerichtet.
- Berechtigungen, die über den Standard einer Rolle hinausgehen, werden nur nach schriftlicher Begründung und Prüfung vergeben.
- Administratorrechte werden nur an wenige Personen vergeben. Für Administratorkonten ist die Mehr-Faktor-Authentifizierung verpflichtend (siehe [Informationssicherheits-Richtlinie, Abschnitt 16.2](Informationssicherheits-Richtlinie.md#162-mehr-faktor-authentifizierung-mfa)).
- Zugriffsrechte auf Systemverzeichnisse und Systemdateien sind restriktiv eingeschränkt.
- Bei personellen Veränderungen werden nicht mehr benötigte Benutzerkonten und Berechtigungen entfernt (siehe [Abschnitt 6](#6-personelle-veränderungen)).
- Bei längerer Abwesenheit (z. B. Karenz oder längerem Krankenstand) werden Benutzerkonten vorübergehend gesperrt.
- Werden für die Zugriffskontrolle Chipkarten, Schlüssel oder Sicherheitstoken eingesetzt, werden Ausgabe und Rückgabe dokumentiert. Die Mitarbeiter werden im richtigen Umgang damit geschult.

## 4 Dokumentation und regelmäßige Überprüfung

- Es ist dokumentiert, welche Benutzerkonten, Benutzergruppen und Rollen bzw. Rechteprofile bestehen, wem sie zugeordnet sind und wer sie freigegeben hat.
- Die IT-Verantwortlichen überprüfen gemeinsam mit den Vorgesetzten mindestens einmal jährlich, ob die Dokumentation dem tatsächlichen Stand entspricht und ob die vergebenen Rechte noch den aktuellen Aufgaben und den Sicherheitsanforderungen entsprechen. So wird verhindert, dass sich über die Jahre unbemerkt Rechte ansammeln (sogenannter Privilege Creep).
- Nicht mehr benötigte Rechte werden entzogen, nicht mehr benötigte Benutzerkonten gelöscht. Die Überprüfung wird dokumentiert.
- Die Dokumentation ist vor unberechtigtem Zugriff geschützt und in die Datensicherung einbezogen.

## 5 Externe Personen und Dienstleister

Betriebsfremde Personen – z. B. Reinigungspersonal, Handwerker oder IT-Dienstleister – können leicht Zugang zu vertraulichen Unternehmensdaten erhalten und stellen unter Umständen eine erhebliche Bedrohung dar. Ergänzend zu den Regeln in der [Informationssicherheits-Richtlinie, Abschnitt 8](Informationssicherheits-Richtlinie.md#8-zutritt-und-besucher) gilt:

- Externe Personen, die über einen längeren Zeitraum im Unternehmen tätig sind und Zugang zu vertraulichen Unterlagen oder Daten erhalten können, werden vor Beginn ihrer Tätigkeit schriftlich zur Vertraulichkeit sowie zur Einhaltung der geltenden Gesetze, Vorschriften und internen Regelungen verpflichtet.
- Verarbeitet ein Dienstleister personenbezogene Daten im Auftrag des Unternehmens, wird ein Auftragsverarbeitungsvertrag (AVV) abgeschlossen.
- Für externes Personal, das nur kurzfristig oder einmalig zum Einsatz kommt, gelten dieselben Regeln wie für Besucher: Der Aufenthalt in sicherheitsrelevanten Bereichen ist nur in Begleitung von Mitarbeitern des Unternehmens erlaubt.
- Ist eine ständige Begleitung nicht möglich, werden zumindest die persönlichen Arbeitsbereiche gesichert (Schreibtisch und Schrank absperren, Computer sperren).
- IT-Dienstleister dürfen für ihre Mitarbeiter ein gemeinsames Benutzerkonto nutzen, sofern vertraglich sichergestellt ist, dass
  - der Dienstleister jederzeit nachvollziehen kann, welcher seiner Mitarbeiter wann auf welche Systeme zugegriffen hat, und diese Information auf Anfrage zur Verfügung stellt,
  - die Zugangsdaten geändert werden, sobald ein Mitarbeiter des Dienstleisters ausscheidet,
  - das Konto mit Mehr-Faktor-Authentifizierung geschützt ist.
- Fernwartungszugänge sind mit Mehr-Faktor-Authentifizierung geschützt.
- Dauerhafte Fernwartungszugänge (z. B. für Überwachung, Updates und Datensicherung) sind zulässig, wenn sie über eine gesicherte Plattform des Dienstleisters erfolgen, jeder Zugriff protokolliert wird und das Unternehmen auf Anfrage Einsicht in die Protokolle erhält.
- Fernwartungszugänge, die nur gelegentlich benötigt werden, werden nur bei Bedarf freigeschaltet.
- Auf einen Computer, an dem gerade ein Mitarbeiter arbeitet, wird nur nach Ankündigung bzw. mit dessen Zustimmung zugegriffen.
- Zugänge externer Personen sind befristet und werden spätestens bei Vertragsende entfernt.

## 6 Personelle Veränderungen

Bei personellen Veränderungen – insbesondere beim Ausscheiden von Mitarbeitern – sind die folgenden Punkte zu erledigen. Die Checkliste ergänzt die Regeln in der [Informationssicherheits-Richtlinie, Abschnitt 6](Informationssicherheits-Richtlinie.md#6-eintritt-wechsel-und-austritt-von-mitarbeitern).

**Wechsel der Aufgaben**

- Die Berechtigungen werden an die neuen Aufgaben angepasst; nicht mehr benötigte Rechte werden entzogen, statt nur neue hinzuzufügen.

**Austritt**

- Die IT-Verantwortlichen werden rechtzeitig vor dem letzten Arbeitstag informiert.
- Sämtliche Unterlagen, Schlüssel, Zutrittskarten, Sicherheitstoken und zur Verfügung gestellten IT-Geräte (z. B. Notebook, Mobiltelefon, Datenträger) werden zurückgefordert; die Rückgabe wird dokumentiert.
- Spätestens am letzten Arbeitstag werden sämtliche Zugangsberechtigungen und Zugriffsrechte entzogen bzw. die Benutzerkonten gesperrt – auch Fernzugänge (VPN), Cloud-Dienste und externe Portale.
- Für MFA registrierte Geräte und Authenticator-Apps werden aus allen Konten entfernt.
- Zugangsdaten, die der Person im Rahmen einer genehmigten Ausnahme bekannt waren, werden sofort geändert.
- Scheiden Administratoren oder andere Schlüsselpersonen aus, werden alle Passwörter geändert, die ihnen bekannt waren – einschließlich Notfall- und Gerätezugängen (z. B. Router, Firewall, WLAN).
- Bestehende Benutzerkonten werden nicht an neue Mitarbeiter weitergegeben. Jeder neue Mitarbeiter erhält ein eigenes, neues Konto.
- Der Umgang mit dem E-Mail-Postfach (Abwesenheitsnachricht, Weiterleitung, Zugriff) erfolgt gemäß der Informationssicherheits-Richtlinie.
