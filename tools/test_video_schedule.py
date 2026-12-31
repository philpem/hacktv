# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the line scheduler through HackTV's file-output interface.

Use finite media to cover partial batches, frame and field boundaries,
source changes and worker shutdown. Compare the complete complex waveform
so the regression also sees video filter and audio modulator state.
"""

from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


DEFAULT_BINARY = Path(__file__).resolve().parents[1] / "src" / "hacktv"
HACKTV = Path(os.environ.get("HACKTV_TEST_BINARY", DEFAULT_BINARY)).resolve()
TIMEOUT_SECONDS = 20


@unittest.skipUnless(HACKTV.is_file(), "build HackTV to test the line scheduler")
class VideoScheduleTest(unittest.TestCase):
    def test_line_batch_rejects_invalid_size_and_unsupported_mode(self):
        for mode, size, diagnostic in (("i", "0", "requires an integer"),
                                       ("i", "17", "requires an integer"),
                                       ("i", "8x", "requires an integer"),
                                       ("m", "8", "supports a 625-line PAL VSB raster")):
            with self.subTest(mode=mode, size=size):
                result = subprocess.run(
                    (HACKTV, "-m", mode, "--line-batch", size, "-o", "file:-", "test"),
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                    text=True, timeout=TIMEOUT_SECONDS, check=False)
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertIn(diagnostic, result.stderr)

    @unittest.skipUnless(shutil.which("ffmpeg"), "FFmpeg is required for the finite source")
    def test_batched_pal_matches_single_line_across_source_boundaries(self):
        with tempfile.TemporaryDirectory(prefix="hacktv-line-schedule-") as directory:
            folder = Path(directory)
            clip = folder / "motion.mkv"
            # Seven frames give a short run with a partial batch at every
            # 625-line frame boundary. Use a programme tone to exercise FM
            # and NICAM state instead of relying on a silent carrier.
            subprocess.run(
                ("ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=416x288:rate=25",
                 "-f", "lavfi", "-i", "sine=frequency=997:sample_rate=32000",
                 "-t", "0.28", "-threads:v", "1", "-c:v", "ffv1", "-c:a", "pcm_s16le", clip),
                check=True, timeout=TIMEOUT_SECONDS)

            for rate, options in ((16_000_000, ()), (20_000_000, ("--interlace",))):
                with self.subTest(sample_rate=rate):
                    reference = self.render(folder, clip, rate, options, 1)
                    for size in (8, 16):
                        with self.subTest(batch=size):
                            self.assertEqual(self.render(folder, clip, rate, options, size), reference,
                                             "waveform size and SHA-256 must match single-line output")

    def render(self, folder, clip, rate, options, batch):
        """Run through EOF on two inputs and return the I/Q size and digest."""
        output = folder / "output.iq"
        result = subprocess.run(
            (HACKTV, "-m", "i", "-s", str(rate), "--pixelrate", "16000000", "--filter", "--vits",
             *options, "--line-batch", str(batch), "--type", "int16", "-o", f"file:{output}", clip, clip),
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            text=True, timeout=TIMEOUT_SECONDS, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        size = output.stat().st_size
        # Two 280 ms inputs must produce more than half a second of I/Q.
        # A complex sample occupies four bytes in the requested format.
        self.assertGreater(size, rate * 2, result.stderr)
        digest = sha256()
        with output.open("rb") as samples:
            while block := samples.read(1024 * 1024):
                digest.update(block)
        return size, digest.hexdigest()


if __name__ == "__main__":
    unittest.main()
