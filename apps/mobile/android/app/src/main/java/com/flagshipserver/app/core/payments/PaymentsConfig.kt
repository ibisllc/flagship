// Every payment number in one place: the Kotlin twin of packages/protocol/src/paymentsConfig.ts. The app reads the
// live copy from `GET /api/payments/config` and falls back to these defaults (the vectors pin them).

package com.flagshipserver.app.core.payments

import com.flagshipserver.app.core.voici.VoiciJs
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

import kotlin.math.floor

/** Business never bills fewer seats than this, whatever the config says (owner, 2026-12-01). */
const val BUSINESS_MIN_SEATS_FLOOR: Long = 3

data class PlanNumbers(val unitsPerMonth: Long, val includedGb: Long)

data class OverageNumbers(val blockUnits: Long, val blockGb: Long, val defaultCapUnits: Long, val maxCapUnits: Long, val buyBelowGb: Long)

/** The Business plan for orgs (packages/protocol/src/paymentsConfig.ts `business`): per seat, from the org's wallet. */
data class BusinessNumbers(
    val unitsPerSeatMonth: Long = 6,
    val minSeats: Long = 3,
    val maxSeats: Long = 10_000,
    val egressGbPerSeat: Long = 100,
    val trialSeats: Long = 10,
    val trialDays: Long = 30,
    val batchMinUnits: Long = 100,
    val batchMaxUnits: Long = 5000,
)

/** Flagship Vault space (packages/protocol/src/paymentsConfig.ts `vault`): 50 GB blocks, included with a plan or bought. */
data class VaultNumbers(
    val blockGb: Long = 50,
    val blockUnits: Long = 1,
    val tbBlocks: Long = 20,
    val tbBlockUnits: Long = 12,
    val includedPro: Long = 1,
    val includedProMax: Long = 4,
    val maxBlocks: Long = 2000,
    val readOnlyDays: Long = 30,
    val deleteAfterDays: Long = 60,
) {
    /** Units a month for [blocks] blocks: every full TB at the TB price, the rest per block, capped at the TB price. */
    fun unitsPerMonth(blocks: Long): Long {
        if (blocks <= 0) return 0
        return (blocks / tbBlocks) * tbBlockUnits + minOf((blocks % tbBlocks) * blockUnits, tbBlockUnits)
    }
}

data class PaymentsConfig(
    val unitUsd: Long = 1,
    val monthDays: Long = 30,
    val plans: Map<String, PlanNumbers> = mapOf(PRO to PlanNumbers(10, 250), PRO_MAX to PlanNumbers(20, 500)),
    val overage: OverageNumbers = OverageNumbers(5, 100, 10, 100, 10),
    val graceHours: Long = 72,
    val maxAheadDays: Long = 35,
    val lowWaterDays: Long = 3,
    val highWaterDays: Long = 10,
    val activationDelayMaxHours: Long = 24,
    val packs: List<Long> = listOf(10, 30, 120),
    val maxPerRequest: Long = 30,
    val business: BusinessNumbers = BusinessNumbers(),
    val vault: VaultNumbers = VaultNumbers(),
) {
    fun plan(p: String): PlanNumbers = plans[p] ?: plans.getValue(PRO)

    /** How long one voucher keeps [p] running (Pro 3 days, Pro Max 36 hours). */
    fun unitMs(p: String): Long = floor((monthDays * DAY_MS).toDouble() / plan(p).unitsPerMonth.toDouble()).toLong()

    /** How long one voucher keeps an org of [seats] paid seats on Business (3 seats: 40 hours). */
    fun orgSeatUnitMs(seats: Long): Long = (monthDays * DAY_MS) / (orgBilledSeats(seats) * business.unitsPerSeatMonth)

    /** The seats an org is billed for: never fewer than the minimum (at least [BUSINESS_MIN_SEATS_FLOOR]). */
    fun orgBilledSeats(seats: Long): Long = maxOf(seats, business.minSeats, BUSINESS_MIN_SEATS_FLOOR)

    /** Vouchers a month of Business costs for [seats] seats. */
    fun orgMonthlyUnits(seats: Long): Long = orgBilledSeats(seats) * business.unitsPerSeatMonth

    fun isOrgSeatCount(seats: Long): Boolean = seats in business.minSeats..business.maxSeats

    fun toJson(): JsonObject {
        fun n(v: Long) = JsonPrimitive(v)
        fun planJson(p: PlanNumbers) = JsonObject(mapOf("unitsPerMonth" to n(p.unitsPerMonth), "includedGb" to n(p.includedGb)))
        return JsonObject(
            mapOf(
                "v" to n(1),
                "unitUsd" to n(unitUsd),
                "monthDays" to n(monthDays),
                "plans" to JsonObject(mapOf(PRO to planJson(plan(PRO)), PRO_MAX to planJson(plan(PRO_MAX)))),
                "overage" to JsonObject(
                    mapOf(
                        "blockUnits" to n(overage.blockUnits), "blockGb" to n(overage.blockGb), "defaultCapUnits" to n(overage.defaultCapUnits),
                        "maxCapUnits" to n(overage.maxCapUnits), "buyBelowGb" to n(overage.buyBelowGb),
                    ),
                ),
                "graceHours" to n(graceHours),
                "maxAheadDays" to n(maxAheadDays),
                "trickle" to JsonObject(mapOf("lowWaterDays" to n(lowWaterDays), "highWaterDays" to n(highWaterDays))),
                "activationDelayMaxHours" to n(activationDelayMaxHours),
                "packs" to JsonArray(packs.map(::n)),
                "maxPerRequest" to n(maxPerRequest),
                "business" to JsonObject(
                    mapOf(
                        "unitsPerSeatMonth" to n(business.unitsPerSeatMonth), "minSeats" to n(business.minSeats), "maxSeats" to n(business.maxSeats),
                        "egressGbPerSeat" to n(business.egressGbPerSeat), "trialSeats" to n(business.trialSeats), "trialDays" to n(business.trialDays),
                        "batchMinUnits" to n(business.batchMinUnits), "batchMaxUnits" to n(business.batchMaxUnits),
                    ),
                ),
                "vault" to JsonObject(
                    mapOf(
                        "blockGb" to n(vault.blockGb), "blockUnits" to n(vault.blockUnits), "tbBlocks" to n(vault.tbBlocks),
                        "tbBlockUnits" to n(vault.tbBlockUnits),
                        "includedBlocks" to JsonObject(mapOf(PRO to n(vault.includedPro), PRO_MAX to n(vault.includedProMax))),
                        "maxBlocks" to n(vault.maxBlocks), "readOnlyDays" to n(vault.readOnlyDays), "deleteAfterDays" to n(vault.deleteAfterDays),
                    ),
                ),
            ),
        )
    }

    companion object {
        const val PRO = "pro"
        const val PRO_MAX = "pro-max"
        val PAID_PLANS = listOf(PRO, PRO_MAX)
        const val DAY_MS = 86_400_000L
        val DEFAULT = PaymentsConfig()

        fun isPaidPlan(p: String?) = p == PRO || p == PRO_MAX

        /** The plan for a `.com` tier (hobby = Pro, maker = Pro Max), or null for free. */
        fun planOfTier(tier: String?): String? = when (tier) { "hobby" -> PRO; "maker" -> PRO_MAX; else -> null }

        /** The defaults with any valid overrides from [raw]; invalid fields keep the default. graceHours is fixed. */
        fun merge(raw: JsonElement?): PaymentsConfig {
            val d = DEFAULT
            val o = VoiciJs.obj(raw) ?: return d
            fun num(v: JsonElement?, fallback: Long, max: Long = 1_000_000): Long = VoiciJs.safeInt(v)?.takeIf { it in 1..max } ?: fallback
            val plans = VoiciJs.obj(o["plans"])
            fun plan(p: String): PlanNumbers {
                val x = VoiciJs.obj(plans?.get(p))
                return PlanNumbers(num(x?.get("unitsPerMonth"), d.plan(p).unitsPerMonth, 1000), num(x?.get("includedGb"), d.plan(p).includedGb))
            }
            val ov = VoiciJs.obj(o["overage"])
            val tr = VoiciJs.obj(o["trickle"])
            val bz = VoiciJs.obj(o["business"])
            val db = d.business
            val vz = VoiciJs.obj(o["vault"])
            val dv = d.vault
            val vInc = VoiciJs.obj(vz?.get("includedBlocks"))
            fun nonNeg(v: JsonElement?, fallback: Long, max: Long): Long = VoiciJs.safeInt(v)?.takeIf { it in 0..max } ?: fallback
            val packsArr = VoiciJs.arr(o["packs"])
            val packs = packsArr?.takeIf { a -> a.size in 1..6 && a.all { VoiciJs.safeInt(it)?.let { n -> n in 1..1000 } == true } }
                ?.map { VoiciJs.safeInt(it)!! } ?: d.packs
            var out = PaymentsConfig(
                unitUsd = num(o["unitUsd"], d.unitUsd, 100),
                monthDays = num(o["monthDays"], d.monthDays, 31),
                plans = mapOf(PRO to plan(PRO), PRO_MAX to plan(PRO_MAX)),
                overage = OverageNumbers(
                    num(ov?.get("blockUnits"), d.overage.blockUnits, 100),
                    num(ov?.get("blockGb"), d.overage.blockGb),
                    num(ov?.get("defaultCapUnits"), d.overage.defaultCapUnits, 1000),
                    num(ov?.get("maxCapUnits"), d.overage.maxCapUnits, 10_000),
                    num(ov?.get("buyBelowGb"), d.overage.buyBelowGb),
                ),
                graceHours = d.graceHours,
                maxAheadDays = num(o["maxAheadDays"], d.maxAheadDays, 400),
                lowWaterDays = num(tr?.get("lowWaterDays"), d.lowWaterDays, 60),
                highWaterDays = num(tr?.get("highWaterDays"), d.highWaterDays, 120),
                activationDelayMaxHours = num(o["activationDelayMaxHours"], d.activationDelayMaxHours, 24 * 7),
                packs = packs.sorted(),
                maxPerRequest = num(o["maxPerRequest"], d.maxPerRequest, 200),
                business = BusinessNumbers(
                    unitsPerSeatMonth = num(bz?.get("unitsPerSeatMonth"), db.unitsPerSeatMonth, 1000),
                    minSeats = maxOf(BUSINESS_MIN_SEATS_FLOOR, num(bz?.get("minSeats"), db.minSeats, 1000)),
                    maxSeats = num(bz?.get("maxSeats"), db.maxSeats, 1_000_000),
                    egressGbPerSeat = num(bz?.get("egressGbPerSeat"), db.egressGbPerSeat),
                    trialSeats = num(bz?.get("trialSeats"), db.trialSeats, 10_000),
                    trialDays = num(bz?.get("trialDays"), db.trialDays, 365),
                    batchMinUnits = num(bz?.get("batchMinUnits"), db.batchMinUnits, 100_000),
                    batchMaxUnits = num(bz?.get("batchMaxUnits"), db.batchMaxUnits, 100_000),
                ),
                vault = VaultNumbers(
                    blockGb = num(vz?.get("blockGb"), dv.blockGb, 10_000),
                    blockUnits = num(vz?.get("blockUnits"), dv.blockUnits, 1000),
                    tbBlocks = num(vz?.get("tbBlocks"), dv.tbBlocks, 10_000),
                    tbBlockUnits = num(vz?.get("tbBlockUnits"), dv.tbBlockUnits, 100_000),
                    includedPro = nonNeg(vInc?.get(PRO), dv.includedPro, 10_000),
                    includedProMax = nonNeg(vInc?.get(PRO_MAX), dv.includedProMax, 10_000),
                    maxBlocks = num(vz?.get("maxBlocks"), dv.maxBlocks, 1_000_000),
                    readOnlyDays = num(vz?.get("readOnlyDays"), dv.readOnlyDays, 365),
                    deleteAfterDays = num(vz?.get("deleteAfterDays"), dv.deleteAfterDays, 3650),
                ),
            )
            if (out.vault.deleteAfterDays < out.vault.readOnlyDays) out = out.copy(vault = dv)
            if (out.business.maxSeats < out.business.minSeats || out.business.batchMaxUnits < out.business.batchMinUnits) out = out.copy(business = db)
            if (out.highWaterDays <= out.lowWaterDays || out.maxAheadDays <= out.highWaterDays) out = out.copy(lowWaterDays = d.lowWaterDays, highWaterDays = d.highWaterDays)
            if (out.maxAheadDays <= out.highWaterDays) out = out.copy(maxAheadDays = d.maxAheadDays)
            return out
        }
    }
}

/** Which rails sell vouchers (`GET /api/payments/config` `rails`; absent: none). */
data class PaymentRails(val stripe: Boolean = false, val apple: Boolean = false, val google: Boolean = false) {
    companion object {
        fun parse(raw: JsonElement?): PaymentRails {
            val o = VoiciJs.obj(raw) ?: return PaymentRails()
            fun on(k: String) = (o[k] as? JsonPrimitive)?.takeIf { !it.isString }?.content == "true"
            return PaymentRails(on("stripe"), on("apple"), on("google"))
        }
    }
}

/** One pack as the stores sell it: [units] vouchers under [productId] (the same id on both stores). */
data class VoucherProduct(val units: Long, val productId: String) {
    companion object {
        const val PREFIX = "com.flagshipserver.app.vouchers."

        fun productId(units: Long) = "$PREFIX$units"

        /** The pack size a store product id names, or null for an id that isn't ours. */
        fun units(productId: String): Long? =
            productId.takeIf { it.startsWith(PREFIX) }?.removePrefix(PREFIX)?.takeIf { it.matches(Regex("^[1-9][0-9]{0,3}$")) }?.toLong()

        /** The served `products` (one per pack); when absent or unusable, one per pack of [cfg] by the fixed id rule. */
        fun parse(raw: JsonElement?, cfg: PaymentsConfig): List<VoucherProduct> {
            val served = VoiciJs.arr(raw)?.mapNotNull { e ->
                val o = VoiciJs.obj(e) ?: return@mapNotNull null
                val n = VoiciJs.safeInt(o["units"])?.takeIf { it in 1..1000 } ?: return@mapNotNull null
                val id = VoiciJs.str(o["productId"])?.takeIf { units(it) == n } ?: return@mapNotNull null
                VoucherProduct(n, id)
            }
            if (!served.isNullOrEmpty()) return served.distinctBy { it.productId }.sortedBy { it.units }
            return cfg.packs.map { VoucherProduct(it, productId(it)) }
        }
    }
}
