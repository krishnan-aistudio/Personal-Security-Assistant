package com.cybershield.app.data.learn

enum class ArticleCategory(val title: String) {
    SCAMS("Scams & fraud"),
    PAYMENTS("Payments & UPI"),
    ACCOUNTS("Accounts & passwords"),
    BROWSING("Safe browsing"),
}

data class ArticleSection(val heading: String, val body: String, val bullets: List<String> = emptyList())

data class Article(
    val id: String,
    val title: String,
    val summary: String,
    val category: ArticleCategory,
    val readMinutes: Int,
    val sections: List<ArticleSection>,
    val takeaways: List<String>,
) {
    /** Lower-cased text used for local search. */
    val searchText: String by lazy {
        buildString {
            append(title).append(' ').append(summary).append(' ').append(category.title)
            sections.forEach { append(' ').append(it.heading).append(' ').append(it.body).append(' ').append(it.bullets.joinToString(" ")) }
        }.lowercase()
    }
}

data class SecurityTip(val id: String, val title: String, val body: String, val articleId: String?)
