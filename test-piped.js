


const axios = require('axios');

async function testPiped() {
    try {
        const videoId = "dQw4w9WgXcQ";
        const res = await axios.get(`https://pipedapi.kavin.rocks/streams/${videoId}`);
        if(res.data && res.data.videoStreams) {
            const stream = res.data.videoStreams.find(s => s.videoOnly === false && s.quality === '720p') || res.data.videoStreams[0];
            console.log("Got stream:", stream.url.substring(0, 50) + "...");
        } else {
            console.log("No format streams");
        }
    } catch(e) {
        console.error("Piped Error:", e.message);
    }
}
testPiped();
