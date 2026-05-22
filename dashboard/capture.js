const puppeteer = require('puppeteer');
const fs = require('fs');
const path = require('path');

const delay = ms => new Promise(r => setTimeout(r, ms));

(async () => {
    try {
        console.log('Launching browser...');
        const browser = await puppeteer.launch({
            executablePath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
            defaultViewport: { width: 1920, height: 1080 }
        });
        const page = await browser.newPage();
        
        console.log('Navigating to dashboard...');
        await page.goto('http://localhost:3000', { waitUntil: 'load', timeout: 60000 });
        await delay(3000); // Wait for charts to render

        const imagesDir = path.join(__dirname, '..', 'images');
        if (!fs.existsSync(imagesDir)) fs.mkdirSync(imagesDir);

        console.log('Taking dashboard_main.png...');
        await page.screenshot({ path: path.join(imagesDir, 'dashboard_main.png') });

        console.log('Clicking BACKEND tab...');
        // Find and click the BACKEND tab
        await page.evaluate(() => {
            const tabs = Array.from(document.querySelectorAll('.tab-btn'));
            const backendTab = tabs.find(t => t.textContent.includes('BACKEND'));
            if (backendTab) backendTab.click();
        });
        
        await delay(1000); // wait for tab switch
        
        console.log('Taking dashboard_backend.png...');
        await page.screenshot({ path: path.join(imagesDir, 'dashboard_backend.png') });

        console.log('Clicking LAUNCH SYSTEM...');
        await page.evaluate(() => {
            const btn = document.getElementById('launch-btn');
            if (btn) btn.click();
        });

        await delay(2000); // Wait for terminal output to appear

        console.log('Taking dashboard_launch.png...');
        await page.screenshot({ path: path.join(imagesDir, 'dashboard_launch.png') });

        await browser.close();
        console.log('Done!');
    } catch (e) {
        console.error('Error:', e);
        process.exit(1);
    }
})();
