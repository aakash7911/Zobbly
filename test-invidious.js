const axios = require('axios');

async function testInvidious() {
    try {
        const videoId = "dQw4w9WgXcQ";
        // Trying a public instance
        const res = await axios.get(`https://inv.tux.pizza/api/v1/videos/${videoId}`);
        if(res.data && res.data.formatStreams) {
            const stream = res.data.formatStreams.find(s => s.container === 'mp4' && s.resolution === '720p') || res.data.formatStreams[0];
            console.log("Got stream:", stream.url.substring(0, 50) + "...");
        } else {
            console.log("No format streams");
        }
    } catch(e) {
        console.error("Invidious Error:", e.message);
    }
}
testInvidious();
