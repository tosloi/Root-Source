> Historical notes for the retired ImGui interface. The current scanner uses the WebView2 menu described in README.md.

# Summer photo redesign

The active background is assets/summer-oak.png: an AI-generated photorealistic summer oak with warm sunshine and no exposed roots. It replaces the earlier Blender artwork. Earlier editable Blender experiments remain in assets/tree-scene, but are not embedded in the release.

Run python tools/pack_background.py to encode the image at its native resolution. The resource includes width/height and RGBA pixels; the image is embedded in Root.exe, with no runtime download or Blender dependency.

The redesigned native window is 864 x 528 pixels at 1.2 UI scale. It includes a left text gradient, subtle background drift, view fades, slim progress bar, small spinner, and matching waiting/scanning/upload/completion layouts. Hover changes text/icon brightness only.

Native OpenGL screenshot previews verified scanning and completion layouts. Preview mode performs no scan or upload. Set ROOT_DESIGN_PREVIEW to an absolute PPM output path; optional ROOT_PREVIEW_FINISHED=1 renders completion. Normal launches continue automatic Minecraft scanning.
