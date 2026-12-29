# AuthKit documentation

Use the web palette from Wavern Brandbook v3. Paper and ink carry long-form text. The blue action color identifies links or buttons. Use the darker blue for small links on paper. Use Newsreader for opening titles, Geist for reading and Geist Mono for identifiers. The fonts ship locally under OFL-1.1.

Lead with the reader's task. Keep one primary action and show the protocol it starts. Diagrams must explain an actual boundary, retain their textual source and have a nearby explanation. Keep body text readable without color, motion or a pointer. Test both languages, keyboard focus and the narrow layout before changing navigation.

Build with Node 24, `npm ci --ignore-scripts` then install Chromium with `npx --no-install playwright install chromium`. Run `npm run build` and `npm test`. The portal consumes the repository Markdown. Edit that source and its translation together. Never edit the generated site.
