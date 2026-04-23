use myhash_rs::sha256::sha256;
use myhash_rs::sha512::sha512;

fn main() {
    const H: [u8; 64] = sha512(b"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcd");
    for i in H {
        print!("{:02x}", i);
    }
    println!();

    println!("Hello, world!");
}
