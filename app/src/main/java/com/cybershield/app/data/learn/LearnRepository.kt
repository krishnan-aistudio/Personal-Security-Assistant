package com.cybershield.app.data.learn

import javax.inject.Inject
import javax.inject.Singleton

/** Educational content bundled with the app. Works offline and needs no permissions. */
interface LearnRepository {
    fun articles(): List<Article>
    fun article(id: String): Article?
    fun search(query: String, category: ArticleCategory? = null): List<Article>
    fun tips(): List<SecurityTip>
    fun tipOfTheDay(dayIndex: Long): SecurityTip
}

@Singleton
class LocalLearnRepository @Inject constructor() : LearnRepository {
    override fun articles(): List<Article> = LearnContent.articles
    override fun article(id: String): Article? = LearnContent.articles.firstOrNull { it.id == id }

    override fun search(query: String, category: ArticleCategory?): List<Article> {
        val terms = query.lowercase().split(' ').filter { it.isNotBlank() }
        return LearnContent.articles.filter { article ->
            (category == null || article.category == category) && terms.all { article.searchText.contains(it) }
        }
    }

    override fun tips(): List<SecurityTip> = LearnContent.tips
    override fun tipOfTheDay(dayIndex: Long): SecurityTip = LearnContent.tips[(dayIndex % LearnContent.tips.size).toInt()]
}
