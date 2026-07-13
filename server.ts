import express from "express";
import path from "path";
import dotenv from "dotenv";
import fs from "fs";
import crypto from "crypto";
import { GoogleGenAI, Type } from "@google/genai";
import { createServer as createViteServer } from "vite";

dotenv.config();

const app = express();
const PORT = 3000;

// Setup generous JSON request body limits
app.use(express.json({ limit: "150mb" }));
app.use(express.urlencoded({ limit: "150mb", extended: true }));

const USERS_FILE_PATH = path.join(process.cwd(), "data", "users.json");

// In-memory active session store: token -> userId
const sessions = new Map<string, string>();

interface User {
  id: string;
  username: string;
  fullName: string;
  passwordHash: string;
  salt: string;
  role: "admin" | "user";
  status: "pending" | "approved" | "rejected";
  createdAt: string;
}

function initUsersDb() {
  const dir = path.join(process.cwd(), "data");
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  if (!fs.existsSync(USERS_FILE_PATH)) {
    const defaultSalt = crypto.randomBytes(16).toString("hex");
    const defaultPasswordHash = crypto.createHmac("sha256", defaultSalt).update("admin123").digest("hex");
    
    const defaultAdmin: User = {
      id: "admin-id",
      username: "admin",
      fullName: "Administrator",
      passwordHash: defaultPasswordHash,
      salt: defaultSalt,
      role: "admin",
      status: "approved",
      createdAt: new Date().toISOString()
    };
    
    fs.writeFileSync(USERS_FILE_PATH, JSON.stringify([defaultAdmin], null, 2), "utf8");
    console.log("[Auth DB] Initialized users database with default admin account.");
  }
}

function readUsers(): User[] {
  try {
    if (!fs.existsSync(USERS_FILE_PATH)) {
      initUsersDb();
    }
    const data = fs.readFileSync(USERS_FILE_PATH, "utf8");
    return JSON.parse(data);
  } catch (err) {
    console.error("Error reading users database:", err);
    return [];
  }
}

function writeUsers(users: User[]) {
  try {
    fs.writeFileSync(USERS_FILE_PATH, JSON.stringify(users, null, 2), "utf8");
  } catch (err) {
    console.error("Error writing users database:", err);
  }
}

initUsersDb();

// Authentication API Endpoints
app.post("/api/auth/register", (req, res) => {
  const { username, password, fullName } = req.body;
  if (!username || !password || !fullName) {
    return res.status(400).json({ error: "Please provide username, password, and full name." });
  }

  const normalizedUsername = String(username).trim().toLowerCase();
  const users = readUsers();
  
  if (users.some(u => u.username.toLowerCase() === normalizedUsername)) {
    return res.status(400).json({ error: "Username is already taken." });
  }

  const salt = crypto.randomBytes(16).toString("hex");
  const passwordHash = crypto.createHmac("sha256", salt).update(password).digest("hex");

  const newUser: User = {
    id: "user-" + crypto.randomUUID(),
    username: normalizedUsername,
    fullName: String(fullName).trim(),
    passwordHash,
    salt,
    role: "user",
    status: "pending",
    createdAt: new Date().toISOString()
  };

  users.push(newUser);
  writeUsers(users);

  res.json({ success: true, message: "Registration submitted successfully! Waiting for administrator approval." });
});

app.post("/api/auth/login", (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: "Please enter username and password." });
  }

  const normalizedUsername = String(username).trim().toLowerCase();
  const users = readUsers();
  const user = users.find(u => u.username.toLowerCase() === normalizedUsername);

  if (!user) {
    return res.status(400).json({ error: "Invalid username or password." });
  }

  const hash = crypto.createHmac("sha256", user.salt).update(password).digest("hex");
  if (hash !== user.passwordHash) {
    return res.status(400).json({ error: "Invalid username or password." });
  }

  if (user.status === "pending") {
    return res.status(403).json({ error: "Your registration is pending administrator approval. Please contact the administrator." });
  }

  if (user.status === "rejected") {
    return res.status(403).json({ error: "Your account is disabled or rejected. Please contact the administrator." });
  }

  // Session Token Creation
  const token = crypto.randomBytes(32).toString("hex");
  sessions.set(token, user.id);

  res.json({
    success: true,
    token,
    user: {
      id: user.id,
      username: user.username,
      fullName: user.fullName,
      role: user.role,
      status: user.status
    }
  });
});

// Middleware to extract user from Authorization header
const authenticateUser = (req: any, res: any, next: any) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Session expired or unauthorized. Please log in again." });
  }
  const token = authHeader.split(" ")[1];
  const userId = sessions.get(token);
  if (!userId) {
    return res.status(401).json({ error: "Session expired or unauthorized. Please log in again." });
  }

  const users = readUsers();
  const user = users.find(u => u.id === userId);
  if (!user) {
    return res.status(401).json({ error: "User not found." });
  }

  req.currentUser = user;
  req.currentSessionToken = token;
  next();
};

// Middleware to require admin access
const requireAdmin = (req: any, res: any, next: any) => {
  authenticateUser(req, res, () => {
    if (req.currentUser.role !== "admin") {
      return res.status(403).json({ error: "Access denied. Administrator privileges required." });
    }
    next();
  });
};

app.get("/api/auth/me", authenticateUser, (req: any, res) => {
  res.json({
    id: req.currentUser.id,
    username: req.currentUser.username,
    fullName: req.currentUser.fullName,
    role: req.currentUser.role,
    status: req.currentUser.status
  });
});

app.post("/api/auth/logout", authenticateUser, (req: any, res) => {
  sessions.delete(req.currentSessionToken);
  res.json({ success: true });
});

app.post("/api/auth/change-password", authenticateUser, (req: any, res) => {
  const { oldPassword, newPassword } = req.body;
  if (!oldPassword || !newPassword) {
    return res.status(400).json({ error: "Please enter old and new passwords." });
  }

  const users = readUsers();
  const userIndex = users.findIndex(u => u.id === req.currentUser.id);
  if (userIndex === -1) {
    return res.status(404).json({ error: "User not found." });
  }

  const user = users[userIndex];
  const hash = crypto.createHmac("sha256", user.salt).update(oldPassword).digest("hex");
  if (hash !== user.passwordHash) {
    return res.status(400).json({ error: "Incorrect current password." });
  }

  // Hash new password
  const newSalt = crypto.randomBytes(16).toString("hex");
  const newHash = crypto.createHmac("sha256", newSalt).update(newPassword).digest("hex");

  users[userIndex].salt = newSalt;
  users[userIndex].passwordHash = newHash;
  writeUsers(users);

  res.json({ success: true, message: "Password updated successfully!" });
});

// Admin endpoints
app.get("/api/auth/admin/users", requireAdmin, (req, res) => {
  const users = readUsers().map(u => ({
    id: u.id,
    username: u.username,
    fullName: u.fullName,
    role: u.role,
    status: u.status,
    createdAt: u.createdAt
  }));
  res.json({ users });
});

app.post("/api/auth/admin/approve", requireAdmin, (req, res) => {
  const { userId, action } = req.body; // action: "approve" | "reject" | "pending"
  if (!userId || !action) {
    return res.status(400).json({ error: "Missing required parameters." });
  }

  if (userId === "admin-id") {
    return res.status(400).json({ error: "Cannot modify primary administrator status." });
  }

  const users = readUsers();
  const userIndex = users.findIndex(u => u.id === userId);
  if (userIndex === -1) {
    return res.status(404).json({ error: "User not found." });
  }

  let status: "approved" | "rejected" | "pending" = "pending";
  if (action === "approve") status = "approved";
  else if (action === "reject") status = "rejected";
  
  users[userIndex].status = status;
  writeUsers(users);

  res.json({ success: true, message: `User account has been successfully set to ${status}.` });
});

app.post("/api/auth/admin/delete", requireAdmin, (req, res) => {
  const { userId } = req.body;
  if (!userId) {
    return res.status(400).json({ error: "Missing user ID." });
  }

  if (userId === "admin-id") {
    return res.status(400).json({ error: "Cannot delete primary administrator." });
  }

  const users = readUsers();
  const filtered = users.filter(u => u.id !== userId);
  
  if (filtered.length === users.length) {
    return res.status(404).json({ error: "User not found." });
  }

  writeUsers(filtered);
  res.json({ success: true, message: "User deleted successfully." });
});

// Initialize GoogleGenAI on the server only
const geminiApiKey = process.env.GEMINI_API_KEY;
const ai = geminiApiKey
  ? new GoogleGenAI({
      apiKey: geminiApiKey,
      httpOptions: {
        headers: {
          "User-Agent": "aistudio-build",
        },
      },
    })
  : null;

/**
 * Robust retry helper with exponential backoff.
 * If gemini-3.5-flash encounters a 503 or 429 transient error,
 * it retries with backing off. After multiple attempts, it falls back
 * to general model gemini-3.1-flash-lite to ensure high reliability.
 */
async function callGeminiWithRetry(params: any, retries = 5, baseDelayMs = 1000) {
  if (!ai) {
    throw new Error("AI Client not initialized.");
  }
  
  let currentParams = { ...params };
  
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      const response = await ai.models.generateContent(currentParams);
      return response;
    } catch (error: any) {
      const errorMsg = String(error?.message || error);
      
      const isQuotaExceeded = 
        errorMsg.toLowerCase().includes("quota") || 
        errorMsg.toLowerCase().includes("exhausted") || 
        errorMsg.includes("429");
        
      const isTransient = 
        error?.status === 503 || 
        error?.status === 429 ||
        errorMsg.includes("503") || 
        errorMsg.includes("429") ||
        errorMsg.toLowerCase().includes("overloaded") ||
        errorMsg.toLowerCase().includes("unavailable") ||
        errorMsg.toLowerCase().includes("demand") ||
        isQuotaExceeded;

      if (isQuotaExceeded && attempt < retries) {
        // If quota is exceeded, immediately switch model to a backup to avoid failing the call
        if (currentParams.model === "gemini-3.5-flash") {
          console.warn(`[Gemini API] Quota exceeded/rate limited on gemini-3.5-flash. Switching to gemini-flash-latest immediately.`);
          currentParams.model = "gemini-flash-latest";
          continue;
        } else if (currentParams.model === "gemini-flash-latest") {
          console.warn(`[Gemini API] Quota exceeded/rate limited on gemini-flash-latest. Switching to gemini-3.1-flash-lite immediately.`);
          currentParams.model = "gemini-3.1-flash-lite";
          continue;
        }
      }
         
      if (isTransient && attempt < retries) {
        const delay = baseDelayMs * Math.pow(2, attempt - 1) + Math.random() * 500;
        console.warn(`[Gemini API] Dynamic request failed (Attempt ${attempt}/${retries}). Retrying in ${Math.round(delay)}ms... Error: ${errorMsg}`);
        await new Promise((resolve) => setTimeout(resolve, delay));
      } else {
        throw error;
      }
    }
  }
  throw new Error("Failed after maximum retries");
}

// API routes FIRST
app.get("/api/health", (req, res) => {
  res.json({ status: "active", geminiAvailable: !!geminiApiKey });
});

/**
 * 1. Extract Topics, Chapters, and Learning Outcomes from Syllabus pages (Raw Text)
 */
app.post("/api/extract-syllabus", async (req, res) => {
  try {
    if (!ai) {
      return res.status(500).json({
        error: "Gemini API Key is not configured in Secrets.",
      });
    }

    const { pagesText, class: className, subject, term, session } = req.body;

    if (!pagesText || Object.keys(pagesText).length === 0) {
      return res.status(400).json({ error: "No page text provided for extraction." });
    }

    // Prepare a structured summary of text page by page to pass as context
    let formattedDoc = "";
    Object.entries(pagesText).forEach(([pageNum, text]) => {
      formattedDoc += `--- PAGE ${pageNum} ---\n${String(text).substring(0, 12000)}\n\n`;
    });

    const prompt = `You are an expert curriculum developer. We are processing a school syllabus for:
Class: ${className || "Unspecified"}
Subject: ${subject || "Unspecified"}
Term: ${term || "Unspecified"}
Session: ${session || "Unspecified"}

Analyze the following syllabus text extracted from multiple pages and return an organized syllabus map detailing chapters, main topics beneath them, related learning outcomes, and the specific PAGE numbers where they are located.

Guidelines:
1. Group topics logically by chapters (or units). Give chapters a sensible title and sequential number.
2. For each topic, list specific learning outcomes (what the student will learn/do).
3. Associate each topic with the exact PAGE numbers (integers) it spans according to the parsed page boundaries.
4. Keep the output neat, accurate, and completely literal to the input text. Do not hallucinate content not in the syllabus, but feel free to classify and clean up spelling.

Syllabus Extracted Text:
${formattedDoc}`;

    const response = await callGeminiWithRetry({
      model: "gemini-3.5-flash",
      contents: prompt,
      config: {
        systemInstruction: "You are a professional educational assessor and curriculum alignment scanner. Your goal is to map syllabi into structured chapters, topics, learning outcomes, and page associations.",
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            chapters: {
              type: Type.ARRAY,
              description: "Array of chapters or modules found in the syllabus.",
              items: {
                type: Type.OBJECT,
                properties: {
                  chapterNumber: {
                    type: Type.INTEGER,
                    description: "Sequential chapter number (starts at 1)."
                  },
                  chapterTitle: {
                    type: Type.STRING,
                    description: "Title or unit name of the chapter."
                  },
                  topics: {
                    type: Type.ARRAY,
                    description: "List of educational topics discussed inside this chapter.",
                    items: {
                      type: Type.OBJECT,
                      properties: {
                        topicName: {
                          type: Type.STRING,
                          description: "The name of the topic or sub-concept."
                        },
                        learningOutcomes: {
                          type: Type.ARRAY,
                          items: { type: Type.STRING },
                          description: "Short bullets specifying measurable knowledge or work outcomes."
                        },
                        pages: {
                          type: Type.ARRAY,
                          items: { type: Type.INTEGER },
                          description: "Exact page numbers (integers) where this topic is detailed in the PDF."
                        }
                      },
                      required: ["topicName", "learningOutcomes", "pages"]
                    }
                  }
                },
                required: ["chapterNumber", "chapterTitle", "topics"]
              }
            }
          },
          required: ["chapters"]
        }
      }
    });

    const resultText = response.text || "";
    const syllabusData = JSON.parse(resultText);
    res.json(syllabusData);
  } catch (error: any) {
    console.error("Extraction error:", error);
    res.status(500).json({ error: error?.message || "Internal server error during syllabus extraction." });
  }
});

/**
 * 2. Generate a Test based on Selected Chapters, Topics, or specific PDF Pages context
 */
app.post("/api/generate-test", async (req, res) => {
  try {
    if (!ai) {
      return res.status(500).json({
        error: "Gemini API Key is not configured in Secrets.",
      });
    }

    const {
      class: className,
      subject,
      selectedTopics,
      selectedPages,
      pagesText,
      questionType,
      numberOfQuestions,
      difficulty,
      title,
      description,
      questionCounts
    } = req.body;

    const normalizedClass = (className || "").trim().toLowerCase();
    const normalizedSubject = (subject || "").trim().toLowerCase();

    const numQs = numberOfQuestions || 10;
    const level = difficulty || "medium";
    const qType = questionType || "mixed";

    // Reconstruct selective text context for selected pages if provided
    let contextText = "";
    if (pagesText && selectedPages && selectedPages.length > 0) {
      selectedPages.forEach((pNum: number) => {
        const pageVal = pagesText[pNum] || pagesText[String(pNum)];
        if (pageVal) {
          contextText += `--- Page ${pNum} Context ---\n${pageVal.substring(0, 4000)}\n\n`;
        }
      });
    }

    let questionTypePrompt = "";
    let finalCount = numQs;
    if (questionCounts && typeof questionCounts === "object" && Object.values(questionCounts).some(v => Number(v) > 0)) {
      const counts: string[] = [];
      let total = 0;
      const countsObj = questionCounts as Record<string, number>;
      if (Number(countsObj.mcq) > 0) { counts.push(`${countsObj.mcq} Multiple Choice (MCQ) questions (each with 3 options listed as 'options' array, and type specified as 'mcq')`); total += Number(countsObj.mcq); }
      if (Number(countsObj["true-false"]) > 0) { counts.push(`${countsObj["true-false"]} True/False questions (with options ['True', 'False'], and type specified as 'true-false')`); total += Number(countsObj["true-false"]); }
      if (Number(countsObj["fill-blanks"]) > 0) { counts.push(`${countsObj["fill-blanks"]} Fill in the Blanks questions (type specified as 'fill-blanks')`); total += Number(countsObj["fill-blanks"]); }
      if (Number(countsObj["match-following"]) > 0) { counts.push(`${countsObj["match-following"]} Match the Following Column questions (type specified as 'match-following')`); total += Number(countsObj["match-following"]); }
      if (Number(countsObj["short-answer"]) > 0) { counts.push(`${countsObj["short-answer"]} Short Answer questions (which are brief conceptual/descriptive questions requiring 2-3 sentences answers, type specified as 'short-answer')`); total += Number(countsObj["short-answer"]); }
      if (Number(countsObj["long-answer"]) > 0) { counts.push(`${countsObj["long-answer"]} Long Answer questions (which are structured, detailed subjective/essay-type questions requiring detailed explanations/steps, points should be 5+, type specified as 'long-answer')`); total += Number(countsObj["long-answer"]); }
      if (Number(countsObj.dictation) > 0) { counts.push(`${countsObj.dictation} Dictation questions (words or complete lines to be dictated, type specified as 'dictation')`); total += Number(countsObj.dictation); }
      if (Number(countsObj["word-meaning"]) > 0) { counts.push(`${countsObj["word-meaning"]} Word Meanings / Vocabulary questions (write meanings of the given words, type specified as 'word-meaning')`); total += Number(countsObj["word-meaning"]); }
      if (Number(countsObj.others) > 0) { counts.push(`${countsObj.others} Custom exercise/Oral questions such as Poem Topic/Stanzas, Arabic recitation, tenses or verb form exercises (type specified as 'others')`); total += Number(countsObj.others); }
      
      questionTypePrompt = `Generate a total of exactly ${total} questions partitioned precisely as follows:\n- ` + counts.join("\n- ");
      finalCount = total;
    } else {
      questionTypePrompt = `Question Format Style: ${qType} (e.g. MCQ, True/False, Short Answers, Fill-in-blanks, Match Following) with exactly ${numQs} questions in total.`;
      finalCount = numQs;
    }

    const prompt = `Create a high-quality school exam/test based on:
Class Level: ${className}
Subject: ${subject}
Focus Topics: ${JSON.stringify(selectedTopics || [])}
Selected Syllabus Pages: ${JSON.stringify(selectedPages || [])}
${questionTypePrompt}
Difficulty Level: ${level} (easy, medium, hard)
Randomization Seed: ${Math.random().toString(36).substring(7)}
Current Generation Timestamp: ${new Date().toISOString()}

Syllabus Material / Context Text (EXTREMELY CRITICAL: TREAT AS THE ULTIMATE GROUND TRUTH):
${contextText || "No raw text available; use the selected topics to build relevant age-appropriate curriculum questions according to standard educational milestones."}

CRITICAL ABSOLUTE CONSTRAINTS (MANDATORY ADHERENCE):
1. STRICT EXTRACTION FROM EXERCISES (For Class 1 to 8): You MUST identify and extract questions strictly and solely from the explicit 'Exercise' sections, 'Review' questions, 'Unit End' problems, or 'Assessment' tasks of the provided textbook/syllabus context. Do NOT extract from general descriptive unit paragraphs or running body text.
2. COGNITIVE VARIATION & DIFFERENT PAPERS ON EVERY RUN: To guarantee that a completely different paper is produced on every single run even if the syllabus is the same, you must NOT repeat the exact same set of questions or structures. You must:
   - Select different subsets of questions from the available exercise sections.
   - Shuffle and re-order the questions and options.
   - Modify the parameters of those actual exercise questions—e.g., change the numeric values, equations, or variables in math exercises, swap nouns/verbs/names in grammar exercises, select different terms/definitions, and rotate through different chapters' exercises. This ensures the test is completely fresh and unique every time, yet strictly rooted in actual exercises.
3. ALIGNED TOPICS: Ensure all formulated questions align perfectly with the selected syllabus focus topics.
4. EXACT LANGUAGE REFLECTION: If the textbook text/subject is Urdu, Arabic, or English, formulate the questions and options exactly in their respective scripts with high-quality natural phrasing.
5. EXHAUSTIVE CONCEPT COVERAGE: Ensure a broad coverage of the requested syllabus topics to keep the questions varied.
6. EXCEPTIONS FOR KIDS/KINDERGARTEN LEVEL (Nursery, Playgroup, Prep, Kindergarten, KG):
   For early-childhood classes, standard written exercises may not be fully typed in standard texts. Therefore, you MUST synthesize age-appropriate exercises based strictly on the vocabulary, letters, numbers, phonics, and simple topics present in the syllabus or exercise pages. Formulate these questions to trigger one of the 6 specialized, highly interactive kids' layout engines using these specific wording/type requirements:
   - Style 1: Handwriting Sequence. Question text MUST contain 'Write' and ('to' or 'alphabet' or 'sequence' or 'letter') e.g., 'Write alphabet sequence from a to n' or 'Write letters from A to Z'.
   - Style 2: Write first letter of pictures. Question text MUST contain 'first letter' and ('picture' or 'image') e.g., 'Write the first letter of each picture' or 'Look at the picture and write its first letter'.
   - Style 3: Write missing letters. Question type is 'fill-blanks' or question text MUST contain 'missing letter' e.g., 'Write the missing letters'.
   - Style 4: Match Capital with small letter. Question type is 'match-following' and question text MUST contain ('capital' or 'small' or 'letter' or 'match') e.g., 'Match Capital letter with small letter'.
   - Style 5: Circle / Connect middle letter in circle. Question text MUST contain ('circle' or 'surround' or 'middle letter' or 'connect') e.g., 'Circle the middle letter in the circle' or 'Connect the correct letter'.
   - Style 6: Tick the beginning letter. Question type is 'mcq' or question text MUST contain ('tick' or 'beginning letter') e.g., 'Tick the beginning letter of each picture'.
   EVERY word, letter, count, or drawing used in these styles MUST be strictly sourced from the vocabulary, chapters, or exercise text present in the uploaded syllabus. Do not use external random letters or words that are not in the uploaded pages. All questions must strictly be made from the syllabus and exercise.

Instructions:
1. Generate exactly the exact requested quantity and type of questions as specified above (total: ${finalCount} questions).
2. Formulate correct questions appropriate for class "${className}" (Nursery to Class 8).
   - IMPORTANT: Visual questions (using visualType, visualValue, and visualCount parameters) are STRICTLY RESERVED for Nursery, Prep, Playgroup, and Kindergarten/KG classes. 
   - CRITICAL: For Class 1, Class 2, Class 3, Class 4, Class 5, Class 6, Class 7, Class 8 (Grade 1 to 8) and above, you MUST NOT generate any visual questions. Do NOT set visualType, visualValue, or visualCount. Do NOT ask picture-based or emoji-based count/identification questions for Class 1 to Class 8. Generating visual questions for Class 1 to 8 is a severe fault.
   - For Nursery, Prep, Playgroup, Kindergarten (where visual/picture questions are allowed):
     - To ask 'How many apples are there?', set visualType: 'count', visualValue: 'apple' and visualCount: 5. Then set correctAnswer to '5' or 'Five'.
     - To ask 'Identify the symbol shown in the picture:', set visualType: 'identify', visualValue: 'sun' and make options or correctAnswer match.
     - Select from gorgeous available symbol values: 'apple', 'star', 'heart', 'cat', 'flower', 'fish', 'sun', 'balloon', 'car', 'tree', 'duck'.
   - For Class 1 to Class 8: Create high-quality standard text-based academic questions with points, keys, and logical explanations based strictly on the selected topics / syllabus material.
3. For question tags: use formatting matching requested styles. If 'mcq' is chosen, provide exactly 3 options (e.g. ['kitten', 'puppy', 'mouse']). If 'true-false' is requested, use 'True' and 'False' as option elements. If 'match-following' is selected, output two lists to match together.
4. Output a completely resolved JSON test structure containing instructions, point weights, correct answers, and explanatory guides.
5. LANGUAGE COMPATIBILITY: If the selected subject is Urdu or Arabic, or related to Islamiyat/Arabic/Urdu, or if the Syllabus Material contain Urdu or Arabic letters/text, you MUST generate the title, description, instructions (e.g. 'درج ذیل سوالات کے جوابات لکھیں'), questions, options, correctAnswer, and explanations fully in Urdu or Arabic script. Maintain native grammatical structure and spelling. If the question is true-false in Urdu/Arabic, generate options like ["درست", "غلط"] or ["صح", "خطأ"].
6. MATHEMATICS & FORMULA SUPPORT: If the subject is Mathematics, math, or if the question contains numbers, calculations, equations, fractions, variables, matrices, exponents, or square roots, you MUST output those formulas and equations formatted in standard LaTeX syntax. Use single dollar signs $ ... $ for inline math (e.g., $3x - 5 = 10$, $\frac{1}{2}$) and double dollar signs $$ ... $$ for standalone centered block equations (e.g., $$A = \pi r^2$$). This standard applies to the questionText, options (for MCQs), correctAnswer, and explanations. Never use plain notation like x^2 or sqrt(x); always use LaTeX!
7. CRITICAL DIFFERENTIATION & VARIETY ON EVERY RUN: Every single time a test is generated, you MUST generate a completely unique, freshly formulated set of questions. Do not copy the exact same questions from prior runs. Change numerical values, names, variables, target vocabulary, and sentence structures to guarantee that the paper is different every single time. Never generate the exact same test twice.`;

    const response = await callGeminiWithRetry({
      model: "gemini-3.5-flash",
      contents: prompt,
      config: {
        systemInstruction: `You are a professional school examination author. You design high-quality, highly varied academic worksheets, quizzes, and standard periodic tests. You MUST strictly identify and extract questions solely from the explicit 'Exercise' sections, 'Review' questions, or 'Chapter End' tasks of the provided textbook/syllabus text. To ensure every paper is unique and different on every single run even with the same syllabus, you must dynamically vary parameters of those actual exercise questions—such as changing numbers, variables, formulas, names, sentences, and vocabulary from the syllabus exercises, shuffle the chosen questions, and select different subsets so that the final test is completely distinct and fresh while strictly rooted in the textbook exercises. Provide clear solutions in your response. Only return correct JSON conforming strictly to the requested schema structure.`,
        temperature: 0.85,
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            title: {
              type: Type.STRING,
              description: "Elegant and appropriate title of the test/assessment."
            },
            description: {
              type: Type.STRING,
              description: "A short, engaging description of what the test covers."
            },
            instructions: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: "Standard student instructions (e.g., 'Read carefully', 'Write in legible print')."
            },
            questions: {
              type: Type.ARRAY,
              description: "The list of assessment questions.",
              items: {
                type: Type.OBJECT,
                properties: {
                  id: {
                    type: Type.STRING,
                    description: "A unique short alphanumeric identifier e.g. Q1, Q2."
                  },
                  questionText: {
                    type: Type.STRING,
                    description: "The main text of the question or prompt."
                  },
                  type: {
                    type: Type.STRING,
                    description: "Type of question: 'mcq' | 'true-false' | 'short-answer' | 'long-answer' | 'fill-blanks' | 'match-following' | 'dictation' | 'word-meaning' | 'others'"
                  },
                  options: {
                    type: Type.ARRAY,
                    items: { type: Type.STRING },
                    description: "For MCQ, exactly 3 options. For True/False, ['True','False']. For Match Following, left column options in format 'A: Left Text'. Null for short text."
                  },
                  matchPairs: {
                    type: Type.ARRAY,
                    items: { type: Type.STRING },
                    description: "Only use for match-following: the correct match pairs in format 'A - 2' or 'Left Item -> Right Item' to help the teacher grade."
                  },
                  correctAnswer: {
                    type: Type.STRING,
                    description: "The exact correct answer value (option text or key phrase)."
                  },
                  points: {
                    type: Type.INTEGER,
                    description: "Point allocations, usually from 1 to 5 depending on difficulty."
                  },
                  explanation: {
                    type: Type.STRING,
                    description: "A concise pedagogical explanation of the answer to assist teachers."
                  },
                  visualType: {
                    type: Type.STRING,
                    description: "Optional visual aid for children: 'none' | 'count' | 'identify' | 'custom-image'"
                  },
                  visualValue: {
                    type: Type.STRING,
                    description: "For count/identify: one of 'apple', 'star', 'heart', 'cat', 'flower', 'fish', 'sun', 'balloon', 'car', 'tree', 'duck'."
                  },
                  visualCount: {
                    type: Type.INTEGER,
                    description: "Integer quantity to display (1 to 10) for counting games."
                  }
                },
                required: ["id", "questionText", "type", "correctAnswer", "points"]
              }
            }
          },
          required: ["title", "description", "instructions", "questions"]
        }
      }
    });

    const resultText = response.text || "";
    const testData = JSON.parse(resultText);
    res.json(testData);
  } catch (error: any) {
    console.error("Test generation error:", error);
    res.status(500).json({ error: error?.message || "Internal server error during test generation." });
  }
});

/**
 * 3. AI Assistant: Improve or modify an existing question on the fly
 */
app.post("/api/improve-question", async (req, res) => {
  try {
    if (!ai) {
      return res.status(505).json({ error: "Gemini API Key is not configured." });
    }

    const { question, improvementType, class: className, subject } = req.body;
    if (!question || !improvementType) {
      return res.status(400).json({ error: "Missing required fields question or improvementType." });
    }

    const prompt = `You are a professional educational assessor. Your goal is to improve or modify this question according to the requested operation: "${improvementType}"

Current Lesson Level: Class ${className || "Unspecified"}
Subject: ${subject || "Unspecified"}

Current Question details:
- Original Text: ${question.questionText}
- Type: ${question.type}
- Options (if mcq): ${JSON.stringify(question.options || [])}
- Correct Answer: ${question.correctAnswer}
- Original Explanation: ${question.explanation || "None"}

Improvement Directives based on type:
1. "rephrase": Improve clarity, sentence structure, and vocabulary. Suit for Class level. Concept stays same.
2. "make-harder": Elevate depth and difficulty. Turn simple factual recall into scenario-based application or evaluation.
3. "make-easier": Simplify phrasing, scaffold the concepts, lower syntactic density to make it highly clear.
4. "options": Keep the same question text and correctAnswer, but generate 3 highly educational, plausible multiple-choice distractors. Ensure they are distinct and teachable.

Return highly polished updated properties inside a structured JSON. Don't omit options if it's an MCQ, provide exactly 3 options.
If the subject is Mathematics or contains math/science equations, format them strictly in LaTeX using single dollar signs $ ... $ for inline math and double dollar signs $$ ... $$ for block math (e.g. $y = mx + c$, $$e^{i\pi} + 1 = 0$$).`;

    const response = await callGeminiWithRetry({
      model: "gemini-3.5-flash",
      contents: prompt,
      config: {
        systemInstruction: "You are an elite pedagogical editor specializing in school assessments.",
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            questionText: {
              type: Type.STRING,
              description: "The updated question text/phrase."
            },
            options: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: "For MCQ, 3 options. For True/False, ['True','False']. Null otherwise."
            },
            correctAnswer: {
              type: Type.STRING,
              description: "The correct answer value, matching one of the options (for mcq)."
            },
            explanation: {
              type: Type.STRING,
              description: "Brief pedagogical rationale explaining why the answer is correct."
            }
          },
          required: ["questionText", "correctAnswer"]
        }
      }
    });

    const resultText = response.text || "{}";
    const improvedData = JSON.parse(resultText);
    res.json(improvedData);
  } catch (error: any) {
    console.error("AI question improvement error:", error);
    res.status(500).json({ error: error?.message || "Internal server error during question improvement." });
  }
});

/**
 * 4. AI Assistant: Generate a single question from prompt
 */
app.post("/api/generate-single-question", async (req, res) => {
  try {
    if (!ai) {
      return res.status(505).json({ error: "Gemini API key is not configured." });
    }

    const { prompt: userPrompt, class: className, subject, questionType } = req.body;
    if (!userPrompt) {
      return res.status(400).json({ error: "No prompt supplied to build a question." });
    }

    const prompt = `Synthesize exactly one high-quality academic question on: "${userPrompt}"
Target Class: ${className || "Unspecified"}
Subject: ${subject || "Unspecified"}
Preferred Question Style Type: ${questionType || "mixed/any style matching context"}

Guidelines:
1. Ensure the question fits Class level (Nursery to Class 8 academic criteria).
2. Choose a matching question type: 'mcq', 'true-false', 'short-answer', 'fill-blanks', or 'match-following'.
3. For 'mcq', supply exactly 3 clear options. For 'true-false', options should be ['True', 'False'].
4. Formulate correct solutions & clear teacher explanations.
5. Point weights should range from 1 to 5.
6. For Early childhood/Nursery tasks, optionally provide visualType, visualValue, and visualCount:
   - For counting, set visualType: 'count' & visualValue: 'star' | 'apple' | 'heart' | 'cat' etc. & visualCount: integer (1 to 10).
   - For identification, set visualType: 'identify' & visualValue: chosen symbol keyword.
7. MATHEMATICS & FORMULA SUPPORT: If the topic/prompt relates to math, Mathematics, calculus, algebra, science, or has equations/calculations, format all formulas and equations strictly in LaTeX using single dollar signs $ ... $ for inline math and double dollar signs $$ ... $$ for block math (e.g. $E=mc^2$, $\sqrt{a^2+b^2}$). No plain text math representation; always use standard LaTeX!`;

    const response = await callGeminiWithRetry({
      model: "gemini-3.5-flash",
      contents: prompt,
      config: {
        systemInstruction: "You are a professional item writer for public and private school standardized examinations.",
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            questionText: { type: Type.STRING },
            type: {
              type: Type.STRING,
              description: "'mcq' | 'true-false' | 'short-answer' | 'fill-blanks' | 'match-following'"
            },
            options: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: "Array of options for MCQs. Optional for other types."
            },
            correctAnswer: { type: Type.STRING },
            points: { type: Type.INTEGER, description: "Marks allocation (integer 1 to 5)." },
            explanation: { type: Type.STRING, description: "Short rationale." },
            visualType: {
              type: Type.STRING,
              description: "Standard: 'none' | 'count' | 'identify' | 'custom-image'"
            },
            visualValue: {
              type: Type.STRING,
              description: "symbol keyword like: 'apple' | 'star' | 'heart' | 'cat' | 'flower' | 'fish' | 'sun' | 'balloon' | 'car' | 'tree' | 'duck'"
            },
            visualCount: {
              type: Type.INTEGER,
              description: "quantity to render in counting sequence (1 to 10)"
            }
          },
          required: ["questionText", "type", "correctAnswer", "points"]
        }
      }
    });

    const resultText = response.text || "{}";
    const singleQuestion = JSON.parse(resultText);
    res.json(singleQuestion);
  } catch (error: any) {
    console.error("Single question generation error:", error);
    res.status(500).json({ error: error?.message || "Internal server error during single question creation." });
  }
});

/**
 * 5. AI Assistant: Analyze overall test balancing and build a specialized Grading Rubric
 */
app.post("/api/analyze-test-quality", async (req, res) => {
  try {
    if (!ai) {
      return res.status(505).json({ error: "Gemini API key is not configured." });
    }

    const { test } = req.body;
    if (!test || !test.questions || test.questions.length === 0) {
      return res.status(400).json({ error: "No test material provided for analysis." });
    }

    const formattedQuestionsText = test.questions.map((q: any, i: number) => {
      return `Q${i+1}: ${q.questionText} (${q.type}, ${q.points || 1} Marks) [Key: ${q.correctAnswer}]`;
    }).join("\n");

    const prompt = `Verify the overall balancing, pedagogical quality, and rubric of the following test:
Title: ${test.title}
Class level: ${test.class}
Subject: ${test.subject}
Total Questions: ${test.questions.length}

Questions catalog:
${formattedQuestionsText}

Perform a rigorous curriculum quality check. Deliver:
- overallScore (integer 1-100) assessing balance and grade-appropriateness.
- difficultyDistribution (analysis text summarizing difficulty layers).
- alignmentCheck (evaluation of topic depth, cognitive requirements like Bloom's levels).
- recommendations (list of 3 sharp, actionable tips for refinement).
- rubricTemplate (beautiful, markdown-formatted professional grading rubric, rules, grading scales, and feedback guidelines for the teacher to grade this exam paper beautifully).`;

    const response = await callGeminiWithRetry({
      model: "gemini-3.5-flash",
      contents: prompt,
      config: {
        systemInstruction: "You are a professional educational consultant and director of academics. You double check test papers for strict grade level correctness and design pristine grading guides.",
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            overallScore: { type: Type.INTEGER },
            difficultyDistribution: { type: Type.STRING },
            alignmentCheck: { type: Type.STRING },
            recommendations: {
              type: Type.ARRAY,
              items: { type: Type.STRING }
            },
            rubricTemplate: {
              type: Type.STRING,
              description: "Strictly markdown-formatted rubric instruction guide."
            }
          },
          required: ["overallScore", "difficultyDistribution", "alignmentCheck", "recommendations", "rubricTemplate"]
        }
      }
    });

    const resultText = response.text || "{}";
    const analysisPayload = JSON.parse(resultText);
    res.json(analysisPayload);
  } catch (error: any) {
    console.error("Test analysis error:", error);
    res.status(500).json({ error: error?.message || "Internal server error during quality analysis." });
  }
});

/**
 * 6. AI Assistant: Analyze and extract paper patterns from raw text or PDF content
 */
app.post("/api/extract-patterns", async (req, res) => {
  try {
    if (!ai) {
      return res.status(505).json({ error: "Gemini API key is not configured." });
    }

    const { text } = req.body;
    if (!text || String(text).trim().length === 0) {
      return res.status(400).json({ error: "No pattern text content supplied to parse." });
    }

    const prompt = `You are a professional educational curriculum analyst and academic auditor. Your goal is to inspect the following document or raw text describing paper patterns, exams structures, or tests guidelines, and convert it into a structured set of question counts per educational class/level.

The classes we support are exactly:
- Play
- Nursery
- Prep
- Class 1
- Class 2
- Class 3
- Class 4
- Class 5
- Class 6
- Class 7
- Class 8

For each supported class mentioned or implied in the text:
1. Locate references to different question formats and count of items of each type.
2. The supported formats are:
   - "mcq" (Multiple choice questions)
   - "true-false" (True / False statements)
   - "fill-blanks" (Fill in the blanks)
   - "match-following" (Match the following / Column matching)
   - "short-answer" (Short answer questions)
   - "long-answer" (Long answer or essay/detailed questions)
3. If a particular format is not mentioned or described as 0 for a class, set its count strictly to 0.
4. Estimate difficulty level: 'easy' (default for Play, Nursery, Prep), 'medium' (default for Class 1 to 5), or 'hard' (default for Class 6 to 8) unless explicitly specified otherwise.

Document Text describing patterns:
${String(text).substring(0, 40000)}

Ensure you return a valid JSON object matching the requested schema with the parsed patterns array. If a grade/class has no pattern described in the text, you do not need to include it in the returned array, or you can map it with appropriate estimated numbers.`;

    const response = await callGeminiWithRetry({
      model: "gemini-3.5-flash",
      contents: prompt,
      config: {
        systemInstruction: "You are a professional educational assessor. You analyze exam specifications, syllabus outlines, and syllabus blueprints to extract structured numerical formats for each class level.",
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            patterns: {
              type: Type.ARRAY,
              description: "List of extracted class-wise paper patterns.",
              items: {
                type: Type.OBJECT,
                properties: {
                  class: { 
                    type: Type.STRING, 
                    description: "Class name. Must match one of: 'Play', 'Nursery', 'Prep', 'Class 1', 'Class 2', 'Class 3', 'Class 4', 'Class 5', 'Class 6', 'Class 7', 'Class 8'" 
                  },
                  mcq: { type: Type.INTEGER, description: "Number of MCQs to include" },
                  "true-false": { type: Type.INTEGER, description: "Number of True/False questions" },
                  "fill-blanks": { type: Type.INTEGER, description: "Number of Fill in the Blanks" },
                  "match-following": { type: Type.INTEGER, description: "Number of Match Column elements" },
                  "short-answer": { type: Type.INTEGER, description: "Number of Short Answers" },
                  "long-answer": { type: Type.INTEGER, description: "Number of Long Answers" },
                  difficulty: { 
                    type: Type.STRING, 
                    description: "Pedagogical difficulty: 'easy' | 'medium' | 'hard'" 
                  }
                },
                required: ["class", "mcq", "true-false", "fill-blanks", "match-following", "short-answer", "long-answer", "difficulty"]
              }
            }
          },
          required: ["patterns"]
        }
      }
    });

    const resultText = response.text || "{}";
    const parsedPayload = JSON.parse(resultText);
    res.json(parsedPayload);
  } catch (error: any) {
    console.error("Pattern extraction error:", error);
    res.status(500).json({ error: error?.message || "Internal server error during paper pattern extraction." });
  }
});

// Vite Setup for Development vs production file serving
async function startServer() {
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    // Serve production static assets compiled from Vite
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server is running successfully on port ${PORT}`);
  });
}

startServer();
