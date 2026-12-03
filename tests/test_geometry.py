import unittest

from dkly_ip.ui.geometry import restored_geometry


class GeometryTests(unittest.TestCase):
    def setUp(self):
        self.screen = (1920, 1080)
        self.bounds = (0, 0, 1920, 1080)

    def test_repairs_collapsed_legacy_size(self):
        self.assertEqual(restored_geometry("500x34+250+120", self.screen, self.bounds),
                         ("500x400+250+120", 400))

    def test_moves_offscreen_geometry_to_right_edge(self):
        self.assertEqual(restored_geometry("500x525+9000+9000", self.screen, self.bounds),
                         ("500x525+1370+120", 525))

    def test_keeps_geometry_on_monitor_left_of_primary(self):
        bounds = (-1920, 0, 1920, 1080)
        self.assertEqual(restored_geometry("500x525+-1900+120", self.screen, bounds),
                         ("500x525+-1900+120", 525))

    def test_accepts_relative_tk_offsets(self):
        self.assertEqual(restored_geometry("500x525-10-20", self.screen, self.bounds),
                         ("500x525+1410+535", 525))

    def test_invalid_values_use_default(self):
        for invalid in ("bad", 20, None):
            with self.subTest(invalid=invalid):
                self.assertEqual(restored_geometry(invalid, self.screen, self.bounds),
                                 ("470x400+1400+120", 400))
