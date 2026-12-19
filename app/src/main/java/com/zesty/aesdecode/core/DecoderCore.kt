package com.zesty.aesdecode.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.math.log2
import kotlin.math.min
import kotlin.random.Random

/**
 * Port of d.py / decode_body v2.
 * AES key + IV are embedded and not exposed in the UI.
 */
object DecoderCore {

    const val VERSION = "2.1.0"

    // Embedded credentials — never shown in UI
    private val EMBEDDED_KEY: ByteArray = byteArrayOf(
        0x34, 0x3e, 0x21, 0x3f, 0x44, 0x4d, 0x46, 0x2a,
        0x34, 0x55, 0x2b, 0x3a, 0x54, 0x24, 0x2e, 0x34
    )
    private val EMBEDDED_IV: ByteArray = byteArrayOf(
        0x74, 0x72, 0x75, 0x31, 0x2a, 0x65, 0x4e, 0x21,
        0x74, 0x49, 0x43, 0x2e, 0x62, 0x7d, 0x6a, 0x7e
    )

    private const val HEADER_LEN = 6
    private const val MAX_DEPTH = 24
    private const val MAX_INFLATE = 64 * 1024 * 1024

    private val ISO_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
        .withZone(ZoneOffset.UTC)

    data class Options(
        var minYear: Int = 2009,
        var maxYear: Int = 2036,
        var maxField: Int = 20000,
        var verbose: Boolean = false,
    )

    private class Ctx(val opts: Options) {
        var frame = 0
        val timestamps = JSONArray()
        val loS: Long = Instant.parse("${opts.minYear}-01-01T00:00:00Z").epochSecond
        val hiS: Long = Instant.parse("${opts.maxYear}-01-01T00:00:00Z").epochSecond
    }

    // -------------------- public --------------------

    fun parseInput(text: String): ByteArray {
        val t = text.trim().trim('"', '\'')
        if (t.isEmpty()) throw IllegalArgumentException("input is empty")

        // Hex (spaces / 0x / commas / colons allowed)
        val hexClean = t.replace(Regex("""0x|\\x|[\s:,"']""", RegexOption.IGNORE_CASE), "")
        if (hexClean.isNotEmpty() && hexClean.matches(Regex("(?:[0-9a-fA-F]{2})+"))) {
            return hexToBytes(hexClean)
        }
        if (hexClean.isNotEmpty() && hexClean.length % 2 == 1 && hexClean.matches(Regex("[0-9a-fA-F]+"))) {
            throw IllegalArgumentException("hex has odd length (${hexClean.length}) — check for a missing digit")
        }

        // Base64
        var b64 = t.replace(Regex("""[\s"']"""), "")
        if (b64.matches(Regex("[A-Za-z0-9+/_\\-]+=*"))) {
            val pad = (4 - b64.length % 4) % 4
            b64 += "=".repeat(pad)
            return try {
                if ('-' in b64 || '_' in b64) Base64.getUrlDecoder().decode(b64)
                else Base64.getDecoder().decode(b64)
            } catch (_: Exception) {
                throw IllegalArgumentException("not valid hex or base64")
            }
        }
        throw IllegalArgumentException("not valid hex or base64")
    }

    fun decode(data: ByteArray, opts: Options = Options(), sourceKind: String = "android"): Pair<JSONObject, List<String>> {
        val ctx = Ctx(opts)
        val split = splitFrames(data)
        val framesIn: List<Pair<ByteArray?, ByteArray>> = split ?: listOf(null to data)
        val framesOut = JSONArray()

        framesIn.forEachIndexed { i, (header, body) ->
            ctx.frame = i
            val res = decodeFrame(body, ctx)
            res.put("index", i)
            res.put("header", header?.let { describeHeader(it) } ?: JSONObject.NULL)
            res.put("body_len", body.size)
            framesOut.put(res)
        }

        val doc = JSONObject()
            .put("tool", JSONObject()
                .put("name", "zesty_aes_decode")
                .put("version", VERSION)
                .put("ui", "android"))
            .put("decoded_at_utc", iso(Instant.now()))
            .put("source", JSONObject()
                .put("kind", sourceKind)
                .put("bytes", data.size)
                .put("sha256", sha256Hex(data))
                .put("header_probe", JSONObject()
                    .put("u32_be_at_offset_2", if (data.size >= 6) readU32Be(data, 2) else JSONObject.NULL)
                    .put("total_minus_6", data.size - 6)
                    .put("frames_found", split?.size ?: 0)))
            .put("timestamp_window_years", JSONArray().put(opts.minYear).put(opts.maxYear))
            .put("frames", framesOut)
            .put("timestamps", ctx.timestamps)

        return doc to buildSummary(framesOut, ctx)
    }

    // -------------------- framing --------------------

    private fun splitFrames(data: ByteArray): List<Pair<ByteArray, ByteArray>>? {
        val frames = mutableListOf<Pair<ByteArray, ByteArray>>()
        var pos = 0
        val n = data.size
        while (pos < n) {
            if (n - pos < HEADER_LEN) return null
            val ln = readU32Be(data, pos + 2)
            if (ln < 0 || ln > n) return null
            val end = pos + HEADER_LEN + ln
            if (end > n) return null
            frames += data.copyOfRange(pos, pos + HEADER_LEN) to data.copyOfRange(pos + HEADER_LEN, end)
            pos = end
        }
        if (frames.size == 1 && frames[0].second.isEmpty()) return null
        return frames.ifEmpty { null }
    }

    private fun describeHeader(h: ByteArray) = JSONObject()
        .put("hex", h.toHex())
        .put("u16_be", ((h[0].toInt() and 0xff) shl 8) or (h[1].toInt() and 0xff))
        .put("body_len_u32_be", readU32Be(h, 2))

    // -------------------- crypto --------------------

    private fun cbcDecrypt(ct: ByteArray, key: ByteArray, iv: ByteArray): ByteArray? {
        if (ct.isEmpty() || ct.size % 16 != 0) return null
        return try {
            val cipher = Cipher.getInstance("AES/CBC/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
            cipher.doFinal(ct)
        } catch (_: Exception) {
            null
        }
    }

    private fun stripPadding(plain: ByteArray): Pair<ByteArray, String> {
        if (plain.isNotEmpty()) {
            val pad = plain.last().toInt() and 0xff
            if (pad in 1..16 && plain.size >= pad) {
                var ok = true
                for (i in 0 until pad) {
                    if ((plain[plain.size - 1 - i].toInt() and 0xff) != pad) {
                        ok = false; break
                    }
                }
                if (ok) return plain.copyOfRange(0, plain.size - pad) to "pkcs7"
            }
        }
        var end = plain.size
        while (end > 0 && plain[end - 1] == 0.toByte()) end--
        if (end != plain.size && end > 0) return plain.copyOfRange(0, end) to "zero"
        return plain to "none"
    }

    private fun tryInflate(data: ByteArray): Pair<ByteArray, String>? {
        if (data.size < 2) return null
        val b0 = data[0].toInt() and 0xff
        val b1 = data[1].toInt() and 0xff

        // gzip magic
        if (b0 == 0x1F && b1 == 0x8B) {
            return try {
                GZIPInputStream(ByteArrayInputStream(data)).use { gis ->
                    val out = readLimited(gis, MAX_INFLATE) ?: return null
                    out to "gzip"
                }
            } catch (_: Exception) {
                null
            }
        }

        // zlib header
        if ((b0 and 0x0F) == 8 && (b0 shr 4) <= 7 && (((b0 shl 8) or b1) % 31) == 0) {
            // try with zlib wrapper
            try {
                val inflater = Inflater(false)
                inflater.setInput(data)
                val buf = ByteArray(min(65536, MAX_INFLATE))
                val baos = ByteArrayOutputStream()
                while (!inflater.finished() && baos.size() < MAX_INFLATE) {
                    val n = inflater.inflate(buf)
                    if (n == 0) break
                    baos.write(buf, 0, n)
                }
                inflater.end()
                if (baos.size() > 0) return baos.toByteArray() to "zlib"
            } catch (_: Exception) {
            }
            // raw deflate fallback (skip 2-byte header)
            try {
                val inflater = Inflater(true)
                inflater.setInput(data, 2, data.size - 2)
                val buf = ByteArray(min(65536, MAX_INFLATE))
                val baos = ByteArrayOutputStream()
                while (!inflater.finished() && baos.size() < MAX_INFLATE) {
                    val n = inflater.inflate(buf)
                    if (n == 0) break
                    baos.write(buf, 0, n)
                }
                inflater.end()
                if (baos.size() > 0) return baos.toByteArray() to "zlib-raw"
            } catch (_: Exception) {
            }
        }
        return null
    }

    private fun readLimited(stream: java.io.InputStream, max: Int): ByteArray? {
        val baos = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val n = stream.read(buf)
            if (n <= 0) break
            total += n
            if (total > max) return null
            baos.write(buf, 0, n)
        }
        return baos.toByteArray()
    }

    private fun candidateStreams(body: ByteArray): Sequence<Triple<List<String>, ByteArray, String?>> = sequence {
        val n = body.size
        val aligned = n >= 16 && n % 16 == 0
        val bases = mutableListOf<Triple<List<String>, ByteArray, String?>>()

        // 1) AES-CBC fixed IV (embedded)
        if (aligned) {
            cbcDecrypt(body, EMBEDDED_KEY, EMBEDDED_IV)?.let { plain ->
                val (p, pad) = stripPadding(plain)
                bases += Triple(listOf("aes-cbc/fixed-iv"), p, pad)
            }
        }

        // 2) raw body (no crypto)
        bases += Triple(listOf("none"), body, null)

        // 3) AES-CBC with IV prefix
        if (aligned && n >= 32) {
            val iv = body.copyOfRange(0, 16)
            val ct = body.copyOfRange(16, n)
            cbcDecrypt(ct, EMBEDDED_KEY, iv)?.let { plain ->
                val (p, pad) = stripPadding(plain)
                bases += Triple(listOf("aes-cbc/iv-prefix"), p, pad)
            }
        }

        for ((stages, data, pad) in bases) {
            yield(Triple(stages, data, pad))
            tryInflate(data)?.let { (inf, codec) ->
                yield(Triple(stages + "inflate-$codec", inf, pad))
            }
        }
    }

    // -------------------- protobuf --------------------

    private class ProtoError(msg: String) : Exception(msg)

    private fun readVarint(buf: ByteArray, pos0: Int, strict: Boolean): Pair<Long, Int> {
        var result = 0L
        var shift = 0
        var pos = pos0
        val start = pos
        while (true) {
            if (pos >= buf.size) throw ProtoError("truncated varint")
            val b = buf[pos++].toInt() and 0xff
            result = result or ((b and 0x7f).toLong() shl shift)
            if (b and 0x80 == 0) break
            shift += 7
            if (shift >= 70) throw ProtoError("varint too long")
        }
        if (strict && pos - start > 1 && buf[pos - 1] == 0.toByte()) throw ProtoError("non-canonical")
        return result to pos
    }

    private data class Field(val num: Int, val wire: Int, val value: Any)

    private fun parseFields(buf: ByteArray, strict: Boolean, maxField: Int): Triple<List<Field>, Int, String?> {
        val fields = mutableListOf<Field>()
        var pos = 0
        val n = buf.size
        while (pos < n) {
            try {
                val (tag, p0) = readVarint(buf, pos, strict)
                val num = (tag ushr 3).toInt()
                val wire = (tag and 7).toInt()
                if (num == 0 || num > maxField) throw ProtoError("bad field $num")
                var p = p0
                val value: Any = when (wire) {
                    0 -> {
                        val (v, p2) = readVarint(buf, p, strict); p = p2; v
                    }
                    1 -> {
                        if (p + 8 > n) throw ProtoError("trunc fixed64")
                        val v = buf.copyOfRange(p, p + 8); p += 8; v
                    }
                    2 -> {
                        val (ln, p2) = readVarint(buf, p, strict); p = p2
                        if (ln < 0 || p + ln > n) throw ProtoError("trunc ld")
                        val v = buf.copyOfRange(p, p + ln.toInt()); p += ln.toInt(); v
                    }
                    5 -> {
                        if (p + 4 > n) throw ProtoError("trunc fixed32")
                        val v = buf.copyOfRange(p, p + 4); p += 4; v
                    }
                    else -> throw ProtoError("wire $wire")
                }
                fields += Field(num, wire, value)
                pos = p
            } catch (e: ProtoError) {
                return Triple(fields, pos, e.message)
            }
        }
        return Triple(fields, pos, null)
    }

    // -------------------- frame --------------------

    private fun decodeFrame(body: ByteArray, ctx: Ctx): JSONObject {
        val attempts = JSONArray()
        var best: BestPartial? = null

        for ((stages, data, pad) in candidateStreams(body)) {
            val quick = quickKind(data, ctx.opts)
            attempts.put(
                JSONObject()
                    .put("stages", JSONArray(stages))
                    .put("padding", pad ?: JSONObject.NULL)
                    .put("match", quick?.kind ?: JSONObject.NULL)
            )
            if (quick != null) {
                val out = frameMeta(stages, pad, data, attempts)
                out.put("format", quick.kind)
                out.put(
                    "body",
                    if (quick.kind == "protobuf") decodeMessage(quick.fields!!, ctx, "", 0)
                    else quick.jsonPayload
                )
                return out
            }
            val (fields, pos, _) = parseFields(data, false, ctx.opts.maxField)
            if (fields.isNotEmpty() && data.isNotEmpty()) {
                val cov = pos.toDouble() / data.size
                if (best == null || cov > best.cov) best = BestPartial(cov, stages, data, pad, fields, pos)
            }
        }

        best?.let { b ->
            if (b.cov >= 0.5) {
                val out = frameMeta(b.stages, b.pad, b.data, attempts)
                out.put("format", "protobuf_partial")
                out.put("body", decodeMessage(b.fields, ctx, "", 0))
                if (b.pos < b.data.size) {
                    out.put("trailing_hex", b.data.copyOfRange(b.pos, b.data.size).toHex())
                    out.put("trailing_len", b.data.size - b.pos)
                }
                return out
            }
        }

        val (value, hints, kind) = decodeBlob(body, ctx, "", 0)
        val fallback = frameMeta(listOf("none"), null, body, attempts)
        fallback.put("format", if (kind == "text") "text" else "bytes")
        fallback.put("body", value)
        if (hints.length() > 0) fallback.put("body_hints", hints)
        return fallback
    }

    private data class BestPartial(
        val cov: Double,
        val stages: List<String>,
        val data: ByteArray,
        val pad: String?,
        val fields: List<Field>,
        val pos: Int,
    )

    private data class Quick(val kind: String, val fields: List<Field>? = null, val jsonPayload: Any? = null)

    private fun quickKind(data: ByteArray, opts: Options): Quick? {
        if (data.isEmpty()) return null
        val (fields, _, err) = parseFields(data, true, opts.maxField)
        if (err == null && fields.isNotEmpty()) return Quick("protobuf", fields)
        try {
            val text = String(data, Charsets.UTF_8)
            tryJson(text)?.let { return Quick("json", jsonPayload = it) }
        } catch (_: Exception) {
        }
        return null
    }

    private fun frameMeta(stages: List<String>, pad: String?, data: ByteArray, attempts: JSONArray) =
        JSONObject()
            .put(
                "pipeline",
                JSONObject()
                    .put("stages", JSONArray(stages))
                    .put("padding", pad ?: JSONObject.NULL)
                    .put("attempts", JSONArray(attempts.toString()))
            )
            .put("plain_len", data.size)
            .put("plain_sha256", sha256Hex(data))

    // -------------------- message / value / blob --------------------

    private fun decodeMessage(fields: List<Field>, ctx: Ctx, path: String, depth: Int): JSONObject {
        val counts = fields.groupingBy { it.num }.eachCount()
        val out = JSONObject()
        val hints = JSONObject()
        val seen = mutableMapOf<Int, Int>()

        for (f in fields) {
            val idx = seen.getOrDefault(f.num, 0)
            seen[f.num] = idx + 1
            val key = "f${f.num}"
            val repeated = (counts[f.num] ?: 0) > 1
            val fieldPath = (if (path.isEmpty()) "" else "$path.") + key + if (repeated) "[$idx]" else ""
            var (value, h) = decodeValue(f.wire, f.value, ctx, fieldPath, depth)
            if (ctx.opts.verbose) h = JSONObject(h.toString()).put("wire", f.wire)
            if (repeated) {
                val arr = out.optJSONArray(key) ?: JSONArray().also { out.put(key, it) }
                arr.put(value)
            } else out.put(key, value)
            if (h.length() > 0) hints.put(key + if (repeated) "[$idx]" else "", h)
        }
        if (hints.length() > 0) out.put("_hints", hints)
        return out
    }

    private fun decodeValue(wire: Int, raw: Any, ctx: Ctx, path: String, depth: Int): Pair<Any, JSONObject> {
        val hints = JSONObject()
        when (wire) {
            0 -> {
                val v = raw as Long
                addTime(hints, ctx, path, v.toDouble())
                return v to hints
            }
            1 -> {
                val bytes = raw as ByteArray
                val u = bytesToULongLE(bytes)
                val d = java.nio.ByteBuffer.wrap(bytes).order(java.nio.ByteOrder.LITTLE_ENDIAN).double
                if (plausibleFloat(d, 1e15)) {
                    hints.put("as_uint64", u.toString())
                    addTime(hints, ctx, path, d)
                    return d to hints
                }
                addTime(hints, ctx, path, u.toDouble())
                return u.toString() to hints
            }
            5 -> {
                val bytes = raw as ByteArray
                val u = java.nio.ByteBuffer.wrap(bytes).order(java.nio.ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xffffffffL
                val f = java.nio.ByteBuffer.wrap(bytes).order(java.nio.ByteOrder.LITTLE_ENDIAN).float
                if (plausibleFloat(f.toDouble(), 1e12)) {
                    hints.put("as_uint32", u)
                    return f.toDouble() to hints
                }
                addTime(hints, ctx, path, u.toDouble())
                return u to hints
            }
            else -> {
                val blob = raw as ByteArray
                val (value, blobHints, _) = decodeBlob(blob, ctx, path, depth)
                return value to blobHints
            }
        }
    }

    private fun decodeBlob(raw: ByteArray, ctx: Ctx, path: String, depth: Int): Triple<Any, JSONObject, String> {
        if (raw.isEmpty()) return Triple("", JSONObject(), "text")
        val text = asText(raw)
        var proto: List<Field>? = null
        if (depth < MAX_DEPTH) {
            val (fields, _, err) = parseFields(raw, true, ctx.opts.maxField)
            if (err == null && fields.isNotEmpty()) proto = fields
        }
        if (proto != null && (text == null || (raw[0].toInt() and 0xff) < 0x20)) {
            val hints = if (raw.size < 6) JSONObject().put("weak_nested_guess", true) else JSONObject()
            return Triple(decodeMessage(proto, ctx, path, depth + 1), hints, "message")
        }
        if (text != null) {
            val (value, hints) = decodeText(text, ctx, path)
            return Triple(value, hints, "text")
        }
        return decodeBinary(raw, ctx, path, depth)
    }

    private fun decodeText(s: String, ctx: Ctx, path: String): Pair<String, JSONObject> {
        val hints = JSONObject()
        val t = s.trim()
        tryJson(t)?.let { hints.put("json", it) }
        if (t.all { it.isDigit() } && t.length in 9..19) {
            t.toLongOrNull()?.let { addTime(hints, ctx, path, it.toDouble()) }
        }
        return s to hints
    }

    private fun decodeBinary(raw: ByteArray, ctx: Ctx, path: String, depth: Int): Triple<Any, JSONObject, String> {
        val n = raw.size
        val hints = JSONObject()
        tryInflate(raw)?.let { (inflated, codec) ->
            if (depth < MAX_DEPTH) {
                val (inner, innerHints, _) = decodeBlob(inflated, ctx, "$path~$codec", depth + 1)
                if (innerHints.length() > 0) hints.put("inner", innerHints)
                val value = JSONObject()
                    .put("\$codec", codec)
                    .put("\$compressed_len", n)
                    .put("\$inflated_len", inflated.size)
                    .put("\$data", inner)
                return Triple(value, hints, "inflated")
            }
        }
        if (n >= 16) {
            val ent = entropy(raw)
            hints.put("entropy_bits_per_byte", (ent * 1000).toInt() / 1000.0)
            if (ent / log2(min(n, 256).toDouble()) > 0.9) {
                hints.put("high_entropy", true)
                if (n % 16 == 0) hints.put("len_multiple_of_16", true)
            }
        }
        return Triple(JSONObject().put("\$bytes", raw.toHex()).put("len", n), hints, "bytes")
    }

    // -------------------- helpers --------------------

    private fun asText(b: ByteArray): String? = try {
        val s = String(b, Charsets.UTF_8)
        if (s.any { ch -> ch != '\t' && ch != '\n' && ch != '\r' && (ch.isISOControl() || ch == '\uFFFD') }) null
        else s
    } catch (_: Exception) {
        null
    }

    private fun tryJson(s: String): Any? {
        val t = s.trim()
        if (t.isEmpty() || t.first() !in "{[" || t.last() !in "}]") return null
        return try {
            if (t.startsWith("{")) JSONObject(t) else JSONArray(t)
        } catch (_: Exception) {
            null
        }
    }

    private fun entropy(b: ByteArray): Double {
        if (b.isEmpty()) return 0.0
        val counts = IntArray(256)
        for (x in b) counts[x.toInt() and 0xff]++
        val n = b.size.toDouble()
        var e = 0.0
        for (c in counts) if (c > 0) {
            val p = c / n
            e -= p * log2(p)
        }
        return e
    }

    private fun plausibleFloat(f: Double, hi: Double) =
        f.isFinite() && kotlin.math.abs(f) in 1e-6..hi

    private fun addTime(hints: JSONObject, ctx: Ctx, path: String, v: Double) {
        val lo = ctx.loS.toDouble()
        val hi = ctx.hiS.toDouble()
        val candidates = mutableListOf<Pair<String, Instant>>()
        try {
            when {
                v in lo..<hi -> candidates += "unix_s" to Instant.ofEpochSecond(v.toLong())
                v in lo * 1000..<hi * 1000 -> candidates += "unix_ms" to Instant.ofEpochMilli(v.toLong())
            }
        } catch (_: Exception) {
        }
        for ((unit, instant) in candidates) {
            val stamp = iso(instant)
            val arr = hints.optJSONArray("time") ?: JSONArray().also { hints.put("time", it) }
            arr.put(JSONObject().put("unit", unit).put("utc", stamp))
            ctx.timestamps.put(
                JSONObject()
                    .put("frame", ctx.frame)
                    .put("path", path)
                    .put("unit", unit)
                    .put("raw", v)
                    .put("utc", stamp)
            )
        }
    }

    private fun buildSummary(framesOut: JSONArray, ctx: Ctx): List<String> {
        val lines = mutableListOf<String>()
        for (i in 0 until framesOut.length()) {
            val fr = framesOut.getJSONObject(i)
            val format = fr.optString("format")
            var nFields = 0
            val body = fr.opt("body")
            if (format.startsWith("protobuf") && body is JSONObject) {
                nFields = body.keys().asSequence().count { it != "_hints" }
            }
            val hdr = fr.optJSONObject("header")?.optString("hex") ?: "-"
            val stages = fr.optJSONObject("pipeline")?.optJSONArray("stages")
            val stageStr = if (stages != null) (0 until stages.length()).joinToString("+") { stages.optString(it) } else ""
            val pad = fr.optJSONObject("pipeline")?.opt("padding")
            lines += "frame ${fr.optInt("index")}: stages=$stageStr padding=$pad format=$format keys=$nFields"
            if (format == "bytes" || format == "protobuf_partial") {
                lines += "  note: partial/unknown — still wrote best effort body"
            }
            if (hdr != "-" && hdr.isNotEmpty()) lines += "  header=$hdr"
        }
        if (ctx.timestamps.length() > 0) {
            lines += "timestamps (${ctx.timestamps.length()}):"
            for (i in 0 until minOf(20, ctx.timestamps.length())) {
                val t = ctx.timestamps.getJSONObject(i)
                lines += "  ${t.optString("path")} ${t.optString("unit")} ${t.optString("utc")}"
            }
        }
        return lines
    }

    fun hexToBytes(hex: String): ByteArray {
        val clean = hex.replace(Regex("\\s"), "")
        require(clean.length % 2 == 0) { "odd hex length" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private fun sha256Hex(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(data).toHex()

    private fun iso(instant: Instant): String = ISO_FMT.format(instant)

    private fun readU32Be(data: ByteArray, off: Int): Int =
        ((data[off].toInt() and 0xff) shl 24) or
            ((data[off + 1].toInt() and 0xff) shl 16) or
            ((data[off + 2].toInt() and 0xff) shl 8) or
            (data[off + 3].toInt() and 0xff)

    private fun bytesToULongLE(b: ByteArray): ULong {
        var v = 0uL
        for (i in 0 until 8) v = v or ((b[i].toULong() and 0xffuL) shl (8 * i))
        return v
    }
}
