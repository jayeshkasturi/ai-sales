import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { GoogleGenAI } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

app.use(express.json({ limit: '2mb' }));

// Server-side Gemini API proxy
app.post('/api/gemini', async (req, res) => {
  try {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) {
      return res.status(500).json({ error: 'GEMINI_API_KEY is not configured on the server.' });
    }

    const { model = 'gemini-2.5-flash', contents, systemInstruction, generationConfig } = req.body || {};
    if (!contents) {
      return res.status(400).json({ error: 'Missing contents in request body.' });
    }

    const ai = new GoogleGenAI({ apiKey });
    const config = { ...(generationConfig || {}) };
    if (systemInstruction) {
      config.systemInstruction = systemInstruction;
    }

    const response = await ai.models.generateContent({
      model,
      contents,
      config,
    });

    const text = response.text || response.candidates?.[0]?.content?.parts?.[0]?.text || '';
    res.json({
      candidates: [
        {
          content: {
            parts: [{ text }],
          },
        },
      ],
    });
  } catch (err) {
    console.error('Gemini API proxy error:', err);
    res.status(err?.status || 500).json({
      error: err?.message || 'Failed to generate AI response.',
    });
  }
});

// Serve static files from root
app.use(express.static(__dirname));

// SPA fallback to index.html
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, HOST, () => {
  console.log(`AI Sales Master running on http://${HOST}:${PORT}`);
});
