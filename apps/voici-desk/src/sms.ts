/**
 * Sending a text. No provider is chosen: only the interface exists, and without one the page offers no alert. An
 * implementation must never log or echo the number, and answers `accepted` only when the provider has taken the
 * message (the number is deleted on that answer).
 */
import en from "../../../i18n/voici-desk/en.json";
import es from "../../../i18n/voici-desk/es.json";
import fr from "../../../i18n/voici-desk/fr.json";
import de from "../../../i18n/voici-desk/de.json";
import ptBR from "../../../i18n/voici-desk/pt-BR.json";
import ja from "../../../i18n/voici-desk/ja.json";
import zhHans from "../../../i18n/voici-desk/zh-Hans.json";

export interface SmsProvider {
  send(message: { to: string; text: string }): Promise<{ accepted: boolean }>;
}

const TEXTS: Record<string, { turn: string }> = {
  en: { turn: en.turn.en },
  es: es as { turn: string },
  fr: fr as { turn: string },
  de: de as { turn: string },
  "pt-BR": ptBR as { turn: string },
  ja: ja as { turn: string },
  "zh-Hans": zhHans as { turn: string },
};

export const smsLanguage = (asked: unknown): string => (typeof asked === "string" && Object.hasOwn(TEXTS, asked) ? asked : "en");

export const turnText = (language: string, company: string, link: string): string =>
  TEXTS[smsLanguage(language)]!.turn.replace("{0}", () => company).replace("{1}", () => link);
