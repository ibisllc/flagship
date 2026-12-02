import { describe, expect, it } from "vitest";
import { BUSINESS_MIN_SEATS_FLOOR, DEFAULT_PAYMENTS_CONFIG, mergePaymentsConfig, orgBilledSeats, orgMonthlyUnits, orgSeatUnitMs, isOrgSeatCount } from "../src/index.js";

describe("Business bills at least three seats", () => {
  it("a config cannot lower the minimum below the floor", () => {
    const cfg = mergePaymentsConfig({ business: { minSeats: 1 } });
    expect(BUSINESS_MIN_SEATS_FLOOR).toBe(3);
    expect(cfg.business.minSeats).toBe(3);
    expect(isOrgSeatCount(cfg, 2)).toBe(false);
  });
  it("fewer seats cost as much as three", () => {
    const cfg = DEFAULT_PAYMENTS_CONFIG;
    expect(orgBilledSeats(cfg, 1)).toBe(3);
    expect(orgMonthlyUnits(cfg, 1)).toBe(orgMonthlyUnits(cfg, 3));
    expect(orgSeatUnitMs(cfg, 2)).toBe(orgSeatUnitMs(cfg, 3));
    expect(orgMonthlyUnits(cfg, 5)).toBe(5 * cfg.business.unitsPerSeatMonth);
  });
  it("a higher configured minimum still wins", () => {
    expect(orgBilledSeats(mergePaymentsConfig({ business: { minSeats: 5, maxSeats: 100 } }), 3)).toBe(5);
  });
});
