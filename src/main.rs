use myhash_rs::sha256::sha256;

fn main() {
    const H: [u8; 32] = sha256(b"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcd");
    for i in H {
        print!("{:02x}", i);
    }
    println!();

    println!("Hello, world!");
}
