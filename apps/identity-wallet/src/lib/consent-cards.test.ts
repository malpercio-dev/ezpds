import { describe, it, expect } from "vitest";
import type { ConsentCard } from "$lib/ipc";
import {
  allCards,
  grantedScopeFromCards,
  needsDangerAck,
} from "./consent-cards";

const card = (level: string, grantValues: string[]): ConsentCard => ({
  icon: "other",
  title: "t",
  description: "",
  level,
  warning: null,
  details: [],
  grantValues,
  tokens: grantValues,
});

const preview = {
  requestedScope: [
    "atproto",
    "repo:a",
    "repo:b",
    "identity:handle",
    "blob:image/*",
  ],
  cards: [
    card("default", ["repo:a", "repo:b"]),
    card("danger", ["identity:handle"]),
    card("default", ["blob:image/*"]),
  ],
};

describe("grantedScopeFromCards", () => {
  it("grants every requested token when every card is checked", () => {
    expect(grantedScopeFromCards(preview, allCards(preview.cards))).toBe(
      "atproto repo:a repo:b identity:handle blob:image/*",
    );
  });

  it("drops every token a card carries when it is unchecked", () => {
    expect(grantedScopeFromCards(preview, new Set([1, 2]))).toBe(
      "atproto identity:handle blob:image/*",
    );
  });

  it("always keeps atproto and never grants a token outside the request", () => {
    const widened = {
      ...preview,
      cards: [card("default", ["repo:a", "repo:evil"])],
    };
    expect(grantedScopeFromCards(widened, new Set([0]))).toBe("atproto repo:a");
    expect(grantedScopeFromCards(preview, new Set())).toBe("atproto");
  });

  it("keeps a token two cards share while either stays checked", () => {
    const shared = {
      ...preview,
      cards: [
        card("default", ["repo:a"]),
        card("default", ["repo:a", "repo:b"]),
      ],
    };
    expect(grantedScopeFromCards(shared, new Set([0]))).toBe("atproto repo:a");
  });
});

describe("needsDangerAck", () => {
  it("asks only while a danger card is checked", () => {
    expect(needsDangerAck(preview.cards, allCards(preview.cards))).toBe(true);
    expect(needsDangerAck(preview.cards, new Set([0, 2]))).toBe(false);
  });
});
