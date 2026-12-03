import std;
import os;
import knix_core from "../src";
import knix_core.platform.native;

fn main() {
    let paths = args();
    assert(paths.len == 5);
    let length: i64 = 150003;
    var image: u8[>..] = [7, 11];

    assert(!knix_platform::read_image(paths[1], length - 1, image));
    assert(image.len == 2 && image[0] == 7 && image[1] == 11);
    assert(knix_platform::read_image(paths[1], length, image));
    assert(image.len == length);
    for i in image.len { assert(image[i] == ((i * 37 + i / 251) as! u8)); }

    assert(knix_platform::read_image(paths[2], 0, image) && image.len == 0);
    assert(!knix_platform::read_image(paths[3], length, image));
    assert(!knix_platform::read_image(paths[4], length, image));
    assert(!knix_platform::read_image(str(paths[1], ".missing"), length, image));
    write_stdout("portable file contracts passed\n");
}
