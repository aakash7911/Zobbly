const play = require('play-dl');
//jguvuu

async function test() {
    try {
        console.log("Fetching stream...");
        const stream = await play.stream('https://www.youtube.com/watch?v=jNQXAC9IVRw'); // 'Me at the zoo'
        console.log("Stream fetched successfully:", stream.type);
    } catch(e) {
        console.error("Error:", e.message);
    }
}
test();
