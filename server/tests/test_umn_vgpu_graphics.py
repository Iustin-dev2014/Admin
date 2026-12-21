import unittest,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"vgpu-driver"))
try:import numpy as np
except ImportError:np=None
from vgpu_driver.graphics import rasterize_triangle,resize_nearest
@unittest.skipIf(np is None,"numpy optional")
class GraphicsTests(unittest.TestCase):
    def test_triangle_fills_pixels_inside_bounds(self):
        image=rasterize_triangle([(1,1),(8,1),(1,8)],10,10,(20,40,60))
        self.assertEqual(image.shape,(10,10,3));self.assertTrue(np.any(np.all(image==(20,40,60),axis=-1)))
        self.assertTrue(np.all(image[0,0]==0))
    def test_nearest_resize_preserves_corners(self):
        src=np.array([[1,2],[3,4]],dtype=np.uint8)
        out=resize_nearest(src,4,4)
        self.assertEqual(out.shape,(4,4));self.assertEqual(int(out[0,0]),1);self.assertEqual(int(out[-1,-1]),4)
if __name__=="__main__":unittest.main()
