# Zugriffs- und Berechtigungsmanagement

| Angabe | Wert |
|---|---|
| Version | [1.0] |
| Gültig ab | [TT.MM.JJJJ] |
| Freigegeben durch | [Name, Geschäftsführung] |
| Nächste Überprüfung | [TT.MM.JJJJ] |

*(Funktions-)Bezeichnungen, die in der männlichen Form genannt werden, beziehen sich auf weibliche und männliche Personen gleichermaßen.*

Dieser Leitfaden ergänzt die [Informationssicherheits-Richtlinie](it_sec_policy.md) und richtet sich an die IT-Verantwortlichen, die Geschäftsführung und alle Vorgesetzten, die über Zugriffsrechte entscheiden.

Ziel ist es, Zugriffe auf Dateien und Programme auf das erforderliche Ausmaß zu beschränken. Die Zugriffsrechte auf Anwendungen und Dateisysteme sind geregelt. Die vergebenen Berechtigungen stellen sicher, dass nur Personen zugreifen können, die diesen Zugriff für ihre Tätigkeit benötigen, und sie sind auf das notwendige Ausmaß begrenzt.

**Grundsätze**

- **Need-to-know-Prinzip (Erforderlichkeitsprinzip):** Jeder erhält nur Zugriff auf die Informationen, die er für seine Aufgaben benötigt.
- **Least-Privilege-Prinzip (Prinzip der geringsten Berechtigungen):** Jeder erhält nur die Rechte, die er für seine Aufgaben benötigt – z. B. Lesen statt Ändern, Benutzer statt Administrator.
- **Eine Person, ein Konto:** Jedes Benutzerkonto ist genau einer Person zugeordnet. Geteilte Konten sind nicht zulässig. Ausnahmen gelten nur für IT-Dienstleister ([Abschnitt 5](#5-externe-personen-und-dienstleister)), technische Konten ([Abschnitt 7](#7-technische-konten-dienstkonten)) und Notfall-Administratorkonten ([Abschnitt 8](#8-notfall-administratorkonten-break-glass)).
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
7. [Technische Konten (Dienstkonten)](#7-technische-konten-dienstkonten)
8. [Notfall-Administratorkonten (Break-Glass)](#8-notfall-administratorkonten-break-glass)

---

## 1 Benutzerverwaltung

Die Verwaltung von Benutzern ist ein kritischer Bereich. Es ist genau zu regeln, wer auf welche Daten zugreifen darf und wer berechtigt ist, sie zu verändern oder zu löschen.

- Benutzerkonten und Berechtigungen werden ausschließlich von den IT-Verantwortlichen eingerichtet, geändert und gelöscht.
- Die Personen, die Benutzerkonten verwalten, sind dafür geschult und halten sich nachweislich an die festgelegten Regeln.
- Das Einrichten, Ändern und Löschen von Benutzerkonten und Berechtigungen wird nachvollziehbar und manipulationssicher protokolliert.
- Auf personenbezogene Daten dürfen ausschließlich berechtigte Personen zugreifen.

## 2 Einrichtung und Löschung von Benutzerkonten

- Es ist schriftlich geregelt, wie Benutzerkonten und Benutzergruppen eingerichtet und gelöscht werden (wer beantragt, wer gibt frei, wer richtet ein).
- Jedes Benutzerkonto ist eindeutig einer Person zugeordnet. Geteilte Konten sind nicht zulässig; technisch unvermeidbare Ausnahmen werden von den IT-Verantwortlichen genehmigt und dokumentiert (siehe [Informationssicherheits-Richtlinie, Abschnitt 5](it_sec_policy.md#5-passwörter-und-benutzerkonten)).
- Benutzerkonten, die längere Zeit nicht genutzt wurden (z. B. 90 Tage), werden deaktiviert.
- Benutzerkonten und Benutzergruppen werden ausschließlich über eigene Administratorkonten eingerichtet und gelöscht.
- Mitarbeiter mit Administratorrechten erhalten ein separates Administratorkonto und arbeiten im Alltag mit einem Standardkonto (siehe [Informationssicherheits-Richtlinie, Abschnitt 4.2](it_sec_policy.md#42-software-installation)).
- Nicht benötigte Benutzerkonten – z. B. voreingestellte Gastkonten oder Standard-Administratorkonten von Geräten und Programmen – werden nach Möglichkeit gelöscht, andernfalls deaktiviert. Lässt sich ein voreingestelltes Konto technisch weder löschen noch deaktivieren, wird zumindest das voreingestellte Passwort durch ein sicheres, individuelles Passwort ersetzt.

## 3 Vergabe, Änderung und Entzug von Berechtigungen

- Benutzerkonten und Berechtigungen werden ausschließlich nach tatsächlichem Bedarf für die Aufgabenerfüllung vergeben (Need-to-know- und Least-Privilege-Prinzip).
- Es ist festgelegt, welche Zugriffsrechte welche Funktion bzw. Rolle im Unternehmen erhält. Berechtigungen werden möglichst über Rollen oder Gruppen vergeben, nicht einzeln pro Person.
- Berechtigungen werden vom Vorgesetzten beantragt bzw. freigegeben und von den IT-Verantwortlichen eingerichtet.
- Berechtigungen, die über den Standard einer Rolle hinausgehen, werden nur nach schriftlicher Begründung und Prüfung vergeben.
- Administratorrechte werden nur an wenige Personen vergeben. Für Administratorkonten ist die Mehr-Faktor-Authentifizierung verpflichtend (siehe [Informationssicherheits-Richtlinie, Abschnitt 16.2](it_sec_policy.md#162-mehr-faktor-authentifizierung-mfa)).
- Zugriffsrechte auf Systemverzeichnisse und Systemdateien sind restriktiv eingeschränkt.
- Bei personellen Veränderungen werden nicht mehr benötigte Benutzerkonten und Berechtigungen entfernt (siehe [Abschnitt 6](#6-personelle-veränderungen)).
- Bei längerer Abwesenheit (z. B. Karenz bzw. Elternzeit oder längerem Krankenstand) werden Benutzerkonten vorübergehend gesperrt.
- Werden für die Zugriffskontrolle Chipkarten, Schlüssel oder Sicherheitstoken eingesetzt, werden Ausgabe und Rückgabe dokumentiert. Die Mitarbeiter werden im richtigen Umgang damit geschult.

## 4 Dokumentation und regelmäßige Überprüfung

- Es ist dokumentiert, welche Benutzerkonten, Benutzergruppen und Rollen bzw. Rechteprofile bestehen, wem sie zugeordnet sind und wer sie freigegeben hat. Technische Konten und Notfall-Administratorkonten sind darin ebenfalls erfasst.
- Die IT-Verantwortlichen überprüfen gemeinsam mit den Vorgesetzten mindestens einmal jährlich, ob die Dokumentation dem tatsächlichen Stand entspricht und ob die vergebenen Rechte noch den aktuellen Aufgaben und den Sicherheitsanforderungen entsprechen. So wird verhindert, dass sich über die Jahre unbemerkt Rechte ansammeln (sogenannter Privilege Creep).
- Nicht mehr benötigte Rechte werden entzogen, nicht mehr benötigte Benutzerkonten gelöscht. Die Überprüfung wird dokumentiert.
- Die Dokumentation ist vor unberechtigtem Zugriff geschützt und in die Datensicherung einbezogen.

## 5 Externe Personen und Dienstleister

Betriebsfremde Personen – z. B. Reinigungspersonal, Handwerker oder IT-Dienstleister – können leicht Zugang zu vertraulichen Unternehmensdaten erhalten und stellen unter Umständen eine erhebliche Bedrohung dar. Ergänzend zu den Regeln in der [Informationssicherheits-Richtlinie, Abschnitt 8](it_sec_policy.md#8-zutritt-und-besucher) gilt:

- Externe Personen, die über einen längeren Zeitraum im Unternehmen tätig sind und Zugang zu vertraulichen Unterlagen oder Daten erhalten können, werden vor Beginn ihrer Tätigkeit schriftlich zur Vertraulichkeit sowie zur Einhaltung der geltenden Gesetze, Vorschriften und internen Regelungen verpflichtet.
- Verarbeitet ein Dienstleister personenbezogene Daten im Auftrag des Unternehmens, wird ein Auftragsverarbeitungsvertrag (AVV) abgeschlossen.
- Für externes Personal, das nur kurzfristig oder einmalig zum Einsatz kommt, gelten dieselben Regeln wie für Besucher: Der Aufenthalt in sicherheitsrelevanten Bereichen ist nur in Begleitung von Mitarbeitern des Unternehmens erlaubt.
- Ist eine ständige Begleitung nicht möglich, werden zumindest die persönlichen Arbeitsbereiche gesichert (Schreibtisch und Schrank absperren, Computer sperren).
- Zugänge externer Personen sind befristet und werden spätestens bei Vertragsende entfernt.

**Dienstleister**

Für ein kleines oder mittleres Unternehmen ist es nicht praktikabel, für jeden einzelnen Mitarbeiter eines IT-Dienstleisters eigene Konten anzulegen und laufend zu pflegen. Dienstleister können daher Konten für den Dienstleister als Ganzes erhalten; die Verwaltung seiner Mitarbeiter liegt beim Dienstleister. Voraussetzung ist ein Vertrag, in dem der Dienstleister:

- die Verantwortung für alle Zugriffe über seine Konten übernimmt, einschließlich der Auswahl, Verpflichtung zur Vertraulichkeit und Schulung seiner Mitarbeiter,
- die Zugangsdaten sicher verwaltet und ändert, sobald ein Mitarbeiter des Dienstleisters ausscheidet, der sie kannte,
- die Konten mit Mehr-Faktor-Authentifizierung schützt,
- Sicherheitsvorfälle, die das Unternehmen betreffen, unverzüglich meldet.

Für Fernwartungszugänge gilt:

- Fernwartungszugänge sind mit Mehr-Faktor-Authentifizierung geschützt.
- Dauerhafte Fernwartungszugänge (z. B. für Überwachung, Updates und Datensicherung) sind zulässig, wenn sie über eine gesicherte Plattform des Dienstleisters erfolgen.
- Fernwartungszugänge, die nur gelegentlich benötigt werden, werden nur bei Bedarf freigeschaltet.
- Auf einen Computer, an dem gerade ein Mitarbeiter arbeitet, wird nur nach Ankündigung bzw. mit dessen Zustimmung zugegriffen.
- Bei Vertragsende werden alle Zugänge des Dienstleisters entfernt und alle Zugangsdaten geändert, die ihm bekannt waren.

## 6 Personelle Veränderungen

Bei personellen Veränderungen sind die folgenden Punkte zu erledigen. Die Checkliste ergänzt die Regeln in der [Informationssicherheits-Richtlinie, Abschnitt 6](it_sec_policy.md#6-eintritt-wechsel-und-austritt-von-mitarbeitern).

**Eintritt**

- Der Vorgesetzte beantragt rechtzeitig vor dem ersten Arbeitstag die benötigten Benutzerkonten, Berechtigungen und Geräte bei den IT-Verantwortlichen.
- Berechtigungen werden anhand der Rolle bzw. Funktion vergeben; Rechte eines Vorgängers oder Kollegen werden nicht einfach kopiert.
- Jeder neue Mitarbeiter erhält ein eigenes, neues Benutzerkonto. Bestehende Konten ausgeschiedener Mitarbeiter werden nicht weitergegeben.
- Das Erstpasswort ist einmalig gültig und muss bei der ersten Anmeldung geändert werden. Es wird persönlich oder auf einem getrennten Weg übergeben.
- Die Mehr-Faktor-Authentifizierung wird gemeinsam mit dem Mitarbeiter eingerichtet.
- Ausgegebene Geräte, Schlüssel, Zutrittskarten und Sicherheitstoken werden dokumentiert (siehe [Inventar der Geräte und Software](asset_inventory.md)).
- Der Mitarbeiter wird vor Arbeitsbeginn in die Informationssicherheits-Richtlinie eingewiesen und bestätigt die Kenntnisnahme schriftlich.

**Wechsel der Aufgaben**

- Die Berechtigungen werden an die neuen Aufgaben angepasst; nicht mehr benötigte Rechte werden entzogen, statt nur neue hinzuzufügen.

**Austritt**

- Die IT-Verantwortlichen werden rechtzeitig vor dem letzten Arbeitstag informiert.
- Sämtliche Unterlagen, Schlüssel, Zutrittskarten, Sicherheitstoken und zur Verfügung gestellten IT-Geräte (z. B. Notebook, Mobiltelefon, Datenträger) werden zurückgefordert; die Rückgabe wird dokumentiert.
- Spätestens am letzten Arbeitstag werden sämtliche Zugangsberechtigungen und Zugriffsrechte entzogen bzw. die Benutzerkonten gesperrt – auch Fernzugänge (VPN), Cloud-Dienste und externe Portale.
- Für MFA registrierte Geräte und Authenticator-Apps werden aus allen Konten entfernt.
- Zugangsdaten, die der Person im Rahmen einer genehmigten Ausnahme bekannt waren, werden sofort geändert.
- Scheiden Administratoren oder andere Schlüsselpersonen aus, werden alle Passwörter geändert, die ihnen bekannt waren – einschließlich technischer Konten, Notfall- und Gerätezugängen (z. B. Router, Firewall, WLAN). Der Notfallumschlag wird erneuert.
- Bestehende Benutzerkonten werden nicht an neue Mitarbeiter weitergegeben. Jeder neue Mitarbeiter erhält ein eigenes, neues Konto.
- Der Umgang mit dem E-Mail-Postfach (Abwesenheitsnachricht, Weiterleitung, Zugriff) erfolgt gemäß der [Informationssicherheits-Richtlinie, Abschnitt 9](it_sec_policy.md#9-internet-anwendungen-e-mail-web).

## 7 Technische Konten (Dienstkonten)

**Was sind technische Konten?**

Technische Konten (auch Dienst- oder Servicekonten) werden nicht von einer Person, sondern von Programmen und Geräten verwendet, um sich automatisch bei anderen Systemen anzumelden. Beispiele:

- die Datensicherungssoftware, die auf Server und Netzlaufwerke zugreift
- ein Multifunktionsgerät, das eingescannte Dokumente in einem Netzwerkordner ablegt
- ein Überwachungs- oder Protokollierungssystem, das Daten von Servern und Netzwerkgeräten abruft
- eine Anwendung, die auf eine Datenbank oder über eine Schnittstelle (API) auf einen Cloud-Dienst zugreift

**Wann sind sie zu verwenden?**

Ein technisches Konto wird immer dann eingesetzt, wenn ein Programm oder Gerät dauerhaft und ohne Zutun einer Person auf ein anderes System zugreifen muss. Persönliche Benutzerkonten dürfen dafür nicht verwendet werden: Sonst funktioniert der Vorgang nicht mehr, sobald der Mitarbeiter sein Passwort ändert oder das Unternehmen verlässt, und Zugriffe lassen sich nicht mehr eindeutig zuordnen. Umgekehrt dürfen technische Konten nie von Personen für ihre tägliche Arbeit verwendet werden.

**Regeln**

- Jedes technische Konto hat eine namentlich benannte verantwortliche Person (in der Regel die IT-Verantwortlichen) und einen dokumentierten Zweck.
- Für jeden Zweck bzw. jedes System wird ein eigenes technisches Konto angelegt; ein Konto wird nicht für mehrere Zwecke wiederverwendet.
- Das Konto erhält nur die Rechte, die für seinen Zweck erforderlich sind (z. B. Schreibrecht nur auf den Scan-Ordner, nicht auf das gesamte Netzlaufwerk). Administratorrechte werden nur vergeben, wenn es technisch nicht anders möglich ist.
- Die interaktive Anmeldung (am Bildschirm, per Remotedesktop oder im Webportal) ist – soweit technisch möglich – gesperrt. Ebenso wird der Zugriff auf die Systeme und Netzwerkbereiche beschränkt, von denen aus das Konto tatsächlich genutzt wird.
- Technische Konten erhalten kein E-Mail-Postfach und keinen Internetzugang, sofern ihr Zweck dies nicht erfordert.
- Das Passwort ist zufällig erzeugt und mindestens 24 Zeichen lang und wird im Passwortmanager hinterlegt. Wo möglich, werden statt Passwörtern Zertifikate, Schlüssel oder vom System automatisch verwaltete Dienstkonten verwendet.
- Da Mehr-Faktor-Authentifizierung bei technischen Konten meist nicht möglich ist, wird dies durch die oben genannten Einschränkungen und durch Überwachung ausgeglichen.
- Das Passwort wird geändert, wenn eine Person ausscheidet, die es kannte, oder wenn der Verdacht besteht, dass es bekannt geworden ist.
- Anmeldungen technischer Konten werden protokolliert. Ungewöhnliche Anmeldungen (z. B. interaktiv, von unbekannten Geräten oder zu ungewöhnlichen Zeiten) lösen einen Alarm aus.
- Technische Konten werden in die jährliche Überprüfung ([Abschnitt 4](#4-dokumentation-und-regelmäßige-überprüfung)) einbezogen und gelöscht, sobald das zugehörige System oder Programm außer Betrieb genommen wird.

## 8 Notfall-Administratorkonten (Break-Glass)

**Zweck**

Ein Notfall-Administratorkonto ermöglicht den administrativen Zugriff auf kritische Systeme, wenn die regulären Administratorzugänge nicht funktionieren – z. B. wenn der Dienst für die Mehr-Faktor-Authentifizierung ausfällt, Administratorkonten gesperrt oder kompromittiert sind oder die zuständigen Personen nicht erreichbar sind. Der Name „Break-Glass“ verweist auf den Notfallschalter hinter Glas, der nur im Ernstfall eingeschlagen wird.

**Regeln**

- Für jedes kritische System, bei dem ein Ausfall der regulären Administratorzugänge den Geschäftsbetrieb gefährden würde (z. B. Cloud-Plattform bzw. E-Mail-Dienst, Firewall, Passwortmanager, Virtualisierung, Speichersystem), wird ein Notfall-Administratorkonto eingerichtet – höchstens zwei pro System.
- Notfall-Administratorkonten sind keiner Person zugeordnet und werden niemals für die tägliche Arbeit oder für geplante Wartungsarbeiten verwendet.
- Sie sind nicht von denselben Komponenten abhängig wie die regulären Administratorkonten (z. B. nicht vom selben MFA-Dienst oder Verzeichnisdienst), damit sie auch bei deren Ausfall funktionieren.
- Das Passwort ist zufällig erzeugt und mindestens 24 Zeichen lang. Wird MFA verwendet, kommt ein Hardware-Sicherheitsschlüssel zum Einsatz, der ebenfalls sicher hinterlegt wird.
- Die Zugangsdaten werden ausschließlich im Notfallumschlag hinterlegt (siehe [Notfallplan, Abschnitt 5.4](emergency_plan.md#54-passwörter-und-token)), nicht im täglich genutzten Passwortmanager. Hardware-Sicherheitsschlüssel werden gemeinsam mit dem Notfallumschlag aufbewahrt.
- Jede Anmeldung mit einem Notfall-Administratorkonto löst sofort einen Alarm bei den IT-Verantwortlichen und der Geschäftsführung aus.
- Nach jeder Verwendung wird die Verwendung im [Notfall-Logbuch](emergency_log.md) dokumentiert, das Passwort geändert und der Notfallumschlag erneuert.
- Die Funktion der Notfall-Administratorkonten wird mindestens einmal jährlich getestet, z. B. im Rahmen des Praxistests des Notfallplans. Auch der Test wird dokumentiert und löst den Wechsel des Passworts aus.
