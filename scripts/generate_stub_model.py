"""
Quick ONNX model generator for development.
Generates a minimal LightGBM model and exports to ONNX format.
"""
import numpy as np
from pathlib import Path

def generate_stub_model():
    """Generate a minimal ONNX model for testing."""
    try:
        import lightgbm as lgb
        from onnxmltools import convert_lightgbm
        
        # Create minimal dataset
        X = np.random.rand(100, 15).astype(np.float32)
        y = (np.random.rand(100) > 0.97).astype(int)
        
        # Train minimal model
        model = lgb.LGBMClassifier(
            n_estimators=10,
            num_leaves=5,
            max_depth=3,
            random_state=42,
            verbose=-1,
        )
        model.fit(X, y)
        
        # Export to ONNX
        output_path = Path("ml/serving/models/ato_model.onnx")
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        onnx_model = convert_lightgbm(model)
        from onnxmltools import utils
        utils.save_model(onnx_model, str(output_path))
        
        print(f"✓ Stub model created: {output_path}")
        return True
    except Exception as e:
        print(f"✗ Failed to generate model: {e}")
        return False

if __name__ == "__main__":
    generate_stub_model()
