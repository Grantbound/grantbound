# Video Catch-Up Reference (`communicate` `CATCH-UP --video`)

Follow [`../SKILL.md`](../SKILL.md) (`CATCH-UP` mode), but show what happened in a short, silent, subtitled landscape video of slides instead of a text summary and static visuals.

- **Window:** Starts at the last message the user wrote before this catch-up request (not before an earlier catch-up).
- **Read-only exception:** Writing and rendering the video **outside the repository** (e.g., `/tmp/catch-up-<slug>.mp4`) is the sole exception to `CATCH-UP`'s read-only rule.
- **Reply structure:** Opening sentence + embedded video + one line naming any remaining agent-owned work + the text action items underneath. When the video presents a decision's options, use the exact same option names in the text below. If rendering fails, state so in one line and deliver only the action items.

---

## 1. Slide Craft (Zero Bullet Lists, Zero Tables)

1. **Ground strictly in produced artifacts:** Use actual screenshots, recordings, diffs, and measured data produced by the work, never chat prose about them. Never invent a number, and never draw a UI screen you did not capture. If a visible UI change has no screenshot, say so plainly on its slide and name what changed on screen.
2. **Plan before drawing (private scratch, never printed in reply):**
   - Write the single sentence the user should walk away with.
   - Write one line per slide. Drop any slide that does not change what the user knows.
   - **Cap at 10 slides** (fewer is better).
3. **Evolve one consistent visual metaphor:**
   - Each slide makes **one point**.
   - Build slides on one visual picture and mutate it from slide to slide rather than cutting to unrelated layouts. Keep color and shape semantics identical across every slide.
   - Show the work in pictures: how a subsystem connects, a PR stack with each PR's live status, a before-and-after of a fix, or options side by side. Point directly at what changed with arrows, highlights, and motion.
   - **Hard ban:** A slide is NEVER a bullet list, a status list, a table, or disconnected floating boxes.
4. **Minimal text, zero duplication:**
   - Place short plain-English labels directly on the things they name (never generic tags like `"Tests: pass"`).
   - Never caption what a picture already shows, and never repeat the same fact across slides or in the text underneath.
5. **Honest status reporting:**
   - Show what came of every request the user made and whether it is done, still running, failed, or not checked.
   - Never depict an item as done if it still waits on the user. Highlight any real bug found and fixed along the way.

---

## 2. Subtitles (Fixed Bottom Strip)

- Write **one short subtitle line per slide (~10 words)** stating the slide's takeaway the way you would say it aloud, grounded solely in what that slide shows.
- Explain what the picture *means* instead of reading its labels aloud.
- Place the subtitle inside a **dedicated bottom strip of uniform height** on every slide (empty except for the subtitle) so it never overlaps the visual content. Size it small but crisp and legible when played at chat width.

---

## 3. Rendering & Mandatory Verification

1. **Render a single silent landscape video** (e.g., 16:9 `.mp4`) with smooth transitions between slides:
   - Every frame is the slide edge-to-edge above its subtitle strip.
   - Render frames programmatically from slide images/HTML (never by screen-recording a desktop window).
   - Burn each subtitle directly into its slide's frames so it stays on screen for the entire hold.
2. **Reading-time hold math:**
   - Hold time = time the slide sits fully on screen (excluding transition motion in/out).
   - **Hold at least 1 second per 3 *added* words.**
   - Added words = the slide's subtitle + every word not present on the previous slide (including modified labels). Slide 1 counts all its words. Words inside an embedded screenshot do not count.
3. **Verify the rendered file before embedding (mandatory):**
   - Inspect one rendered frame per slide at chat size to confirm the subtitle is readable and overlaps nothing.
   - Measure actual hold durations by **frame-matching frames to each slide** (never trust a still-frame detector, which miscounts fade tails as still).
   - Compare every slide's measured hold against its added-word count. If any slide moves too fast to read cleanly, extend its hold, re-render, and re-verify before handing off.
