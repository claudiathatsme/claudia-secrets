use std::env;
use std::fs;
use std::path::Path;

fn main() {
    let out_dir = env::var("OUT_DIR").unwrap();
    let key_path = Path::new(&out_dir).join("encryption_key.bin");
    
    // Check for existing key in project root (persists across builds)
    let project_key_path = Path::new("encryption_key.bin");
    
    if project_key_path.exists() {
        // Use existing key
        let key = fs::read(project_key_path).expect("Failed to read existing key");
        fs::write(&key_path, &key).expect("Failed to write key to OUT_DIR");
    } else {
        // Generate new random key
        let key: [u8; 32] = rand::random();
        fs::write(project_key_path, &key).expect("Failed to write key to project");
        fs::write(&key_path, &key).expect("Failed to write key to OUT_DIR");
        println!("cargo:warning=Generated new encryption key. Keep encryption_key.bin safe!");
    }
    
    println!("cargo:rerun-if-changed=encryption_key.bin");
}
