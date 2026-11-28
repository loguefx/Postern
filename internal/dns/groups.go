package dns

// SiteGroups are ready-made sets of sites a device category can block.
// They cover the main domains each service needs; lists are better for
// whole topics (adult sites, gambling).
var SiteGroups = []struct {
	ID, Name string
	Domains  []string
}{
	{"social", "Social media", []string{
		"facebook.com", "fbcdn.net", "facebook.net", "fb.com", "instagram.com", "cdninstagram.com", "tiktok.com", "tiktokv.com",
		"tiktokcdn.com", "byteoversea.com", "ibytedtos.com", "musical.ly", "snapchat.com", "snap.com", "sc-cdn.net", "snapkit.com",
		"twitter.com", "x.com", "twimg.com", "t.co", "reddit.com", "redd.it", "redditmedia.com", "redditstatic.com",
		"pinterest.com", "pinimg.com", "tumblr.com", "threads.net", "bsky.app", "bsky.social", "discord.com", "discord.gg",
		"discordapp.com", "discordapp.net", "whatsapp.com", "whatsapp.net", "telegram.org", "t.me", "bereal.com"}},
	{"video", "Video streaming", []string{
		"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com", "youtubei.googleapis.com",
		"netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net", "twitch.tv", "ttvnw.net", "jtvnw.net",
		"disneyplus.com", "disney-plus.net", "dssott.com", "bamgrid.com", "hulu.com", "hulustream.com", "primevideo.com",
		"aiv-cdn.net", "max.com", "hbomax.com", "vimeo.com", "vimeocdn.com", "dailymotion.com", "crunchyroll.com", "kick.com"}},
	{"games", "Online games", []string{
		"roblox.com", "rbxcdn.com", "roblox.cn", "epicgames.com", "epicgames.dev", "fortnite.com", "unrealengine.com",
		"minecraft.net", "minecraftservices.com", "mojang.com", "steampowered.com", "steamcommunity.com", "steamstatic.com",
		"steamserver.net", "playstation.net", "playstation.com", "xboxlive.com", "xbox.com", "nintendo.net", "nintendo.com",
		"ea.com", "riotgames.com", "leagueoflegends.com", "blizzard.com", "battle.net", "supercell.com", "king.com"}},
	{"shopping", "Shopping", []string{
		"amazon.com", "amazon.co.uk", "amazon.de", "ebay.com", "etsy.com", "aliexpress.com", "temu.com", "shein.com", "wish.com"}},
	{"ai", "AI chat", []string{
		"openai.com", "chatgpt.com", "oaiusercontent.com", "claude.ai", "anthropic.com", "gemini.google.com", "bard.google.com",
		"character.ai", "perplexity.ai", "copilot.microsoft.com"}},
}

// GroupDomains returns a group's domains, or nil if id isn't a group.
func GroupDomains(id string) ([]string, string) {
	for _, g := range SiteGroups {
		if g.ID == id {
			return g.Domains, g.Name
		}
	}
	return nil, ""
}
