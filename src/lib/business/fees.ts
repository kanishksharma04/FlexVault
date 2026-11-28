import type { SellerTier } from "@prisma/client";
import { toPaise } from "../money";
import {
  INSURANCE_RATE,
  INSURANCE_THRESHOLD_INR,
  PRO_MEMBERSHIP_COMMISSION_DISCOUNT,
  SELLER_TIER_COMMISSION,
} from "./constants";

// All amounts here are integer paise; every result is rounded to whole paise.
// The constants stay in rupees (and rates as fractions) and are converted here.

const MIN_COMMISSION_RATE = 0.02;

/** With no bids yet, an auction's first bid must beat 80% of its listing price. */
export function openingBidFloor(listingPricePaise: number): number {
  return Math.round(listingPricePaise * 0.8);
}

/** Items priced at or above the threshold can be insured in transit. */
export function isInsurable(pricePaise: number): boolean {
  return pricePaise >= toPaise(INSURANCE_THRESHOLD_INR);
}

/** Transit insurance for one item, in whole paise. */
export function insuranceFee(pricePaise: number): number {
  return Math.round(pricePaise * INSURANCE_RATE);
}

/** The commission rate (a fraction) charged on a seller's sale. */
export function commissionRateFor(tier: SellerTier, isProMember: boolean): number {
  const base = SELLER_TIER_COMMISSION[tier];
  return isProMember ? Math.max(MIN_COMMISSION_RATE, base - PRO_MEMBERSHIP_COMMISSION_DISCOUNT) : base;
}

/** The platform's cut of a sale, in whole paise. */
export function commissionAmount(pricePaise: number, commissionRate: number): number {
  return Math.round(pricePaise * commissionRate);
}

/** What the seller receives for a sale, in whole paise. */
export function netPayout(pricePaise: number, commissionRate: number): number {
  return pricePaise - commissionAmount(pricePaise, commissionRate);
}
