package com.zesty.aesdecode.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.zesty.aesdecode.R
import com.zesty.aesdecode.core.DecoderCore
import com.zesty.aesdecode.databinding.ActivityMainBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private var lastDoc: JSONObject? = null
    private var busy = false

    private val openDoc = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@registerForActivityResult
        try {
            contentResolver.openInputStream(uri)?.use { input ->
                val bytes = input.readBytes()
                val text = try {
                    val s = String(bytes, Charsets.UTF_8)
                    if (s.all { !it.isISOControl() || it in "\r\n\t" }) s else null
                } catch (_: Exception) {
                    null
                }
                binding.inputBox.setText(text ?: bytes.joinToString("") { "%02x".format(it) })
                setStatus("loaded")
            }
        } catch (e: Exception) {
            Toast.makeText(this, "Open failed: ${e.message}", Toast.LENGTH_SHORT).show()
            setStatus("open failed", ok = false)
        }
    }

    private val createDoc = registerForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri: Uri? ->
        if (uri == null || lastDoc == null) return@registerForActivityResult
        try {
            contentResolver.openOutputStream(uri)?.use { out ->
                out.write(lastDoc!!.toString(2).toByteArray(Charsets.UTF_8))
            }
            setStatus("saved")
            Toast.makeText(this, "Saved", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            Toast.makeText(this, "Save failed: ${e.message}", Toast.LENGTH_SHORT).show()
            setStatus("save failed", ok = false)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.footerText.text = "com.zesty.aesdecode · v${DecoderCore.VERSION}"

        binding.btnPaste.setOnClickListener { onPaste() }
        binding.btnClear.setOnClickListener { onClear() }
        binding.btnOpen.setOnClickListener {
            openDoc.launch(arrayOf("*/*", "text/*", "application/octet-stream"))
        }
        binding.btnDecode.setOnClickListener { onDecode() }
        binding.btnCopy.setOnClickListener { onCopy() }
        binding.btnSave.setOnClickListener {
            createDoc.launch("zesty${(0..999999).random()}.json")
        }
    }

    private fun setStatus(text: String, ok: Boolean = true) {
        binding.statusText.text = text
        binding.statusDot.setTextColor(
            ContextCompat.getColor(this, if (ok) R.color.ok else R.color.danger)
        )
    }

    private fun onPaste() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val text = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()
        if (text.isNullOrBlank()) {
            setStatus("clipboard empty", ok = false)
            return
        }
        binding.inputBox.setText(text)
        setStatus("pasted")
    }

    private fun onClear() {
        binding.inputBox.setText("")
        binding.summaryBox.text = ""
        binding.outputBox.text = ""
        lastDoc = null
        binding.btnCopy.isEnabled = false
        binding.btnSave.isEnabled = false
        setStatus("ready")
    }

    private fun onDecode() {
        if (busy) return
        val text = binding.inputBox.text?.toString()?.trim().orEmpty()
        if (text.isEmpty()) {
            setStatus("no input", ok = false)
            return
        }

        busy = true
        binding.btnDecode.isEnabled = false
        binding.btnDecode.text = "Decoding…"
        setStatus("decoding…")

        lifecycleScope.launch {
            val result = withContext(Dispatchers.Default) {
                try {
                    val data = DecoderCore.parseInput(text)
                    val (doc, lines) = DecoderCore.decode(data)
                    Result.success(Triple(doc, lines, doc.toString(2)))
                } catch (e: Exception) {
                    Result.failure(e)
                }
            }

            busy = false
            binding.btnDecode.isEnabled = true
            binding.btnDecode.text = getString(R.string.decode)

            result.fold(
                onSuccess = { (doc, lines, payload) ->
                    binding.summaryBox.text = lines.joinToString("\n")
                    binding.outputBox.text = payload
                    lastDoc = doc
                    binding.btnCopy.isEnabled = true
                    binding.btnSave.isEnabled = true
                    val nFrames = doc.optJSONArray("frames")?.length() ?: 0
                    val bytes = doc.optJSONObject("source")?.optInt("bytes") ?: 0
                    val fmt = doc.optJSONArray("frames")
                        ?.optJSONObject(0)
                        ?.optString("format")
                        ?: "?"
                    setStatus("ok · $fmt · ${nFrames}f · ${bytes}B")
                },
                onFailure = { e ->
                    binding.summaryBox.text = "${e.javaClass.simpleName}: ${e.message}"
                    binding.outputBox.text = e.stackTraceToString()
                    lastDoc = null
                    binding.btnCopy.isEnabled = false
                    binding.btnSave.isEnabled = false
                    setStatus("failed", ok = false)
                }
            )
        }
    }

    private fun onCopy() {
        val text = binding.outputBox.text?.toString().orEmpty()
        if (text.isBlank()) return
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("zesty", text))
        setStatus("copied")
        Toast.makeText(this, "Copied", Toast.LENGTH_SHORT).show()
    }
}
