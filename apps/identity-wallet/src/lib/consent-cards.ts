import type { ConsentCard, ConsentPreview } from "$lib/ipc";

// Card-level scope reduction for the consent review. The server builds the cards (the same
// ones its sign-in page shows); the wallet only decides which of them stay checked and turns
// that choice into the granted-scope string it signs.

/** Every card starts checked: the default is "grant what was asked", as on the sign-in page. */
export function allCards(cards: ConsentCard[]): Set<number> {
  return new Set(cards.map((_, i) => i));
}

/**
 * The verbatim granted-scope string the wallet signs: `atproto`, then every requested token that
 * a checked card grants, in the order the request listed them. A token outside the request is
 * never granted, whatever a card carries; the server enforces the same bound.
 */
export function grantedScopeFromCards(
  preview: Pick<ConsentPreview, "requestedScope" | "cards">,
  checked: ReadonlySet<number>,
): string {
  const granted = new Set<string>();
  preview.cards.forEach((card, i) => {
    if (checked.has(i)) card.grantValues.forEach((v) => granted.add(v));
  });
  return preview.requestedScope
    .filter((t) => t === "atproto" || granted.has(t))
    .join(" ");
}

/** Whether a checked card is a danger grant, which needs an explicit acknowledgment to approve. */
export function needsDangerAck(
  cards: ConsentCard[],
  checked: ReadonlySet<number>,
): boolean {
  return cards.some((card, i) => card.level === "danger" && checked.has(i));
}
