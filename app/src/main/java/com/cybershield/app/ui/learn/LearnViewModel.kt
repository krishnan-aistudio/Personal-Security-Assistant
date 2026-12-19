package com.cybershield.app.ui.learn

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.learn.Article
import com.cybershield.app.data.learn.ArticleCategory
import com.cybershield.app.data.learn.LearnRepository
import com.cybershield.app.data.prefs.UserPreferencesRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

data class LearnUiState(
    val query: String = "",
    val category: ArticleCategory? = null,
    val articles: List<Article> = emptyList(),
    val readIds: Set<String> = emptySet(),
    val totalArticles: Int = 0,
)

@HiltViewModel
class LearnViewModel @Inject constructor(
    private val learn: LearnRepository,
    private val preferences: UserPreferencesRepository,
) : ViewModel() {

    private val query = MutableStateFlow("")
    private val category = MutableStateFlow<ArticleCategory?>(null)

    val uiState: StateFlow<LearnUiState> = combine(query, category, preferences.preferences) { q, c, prefs ->
        LearnUiState(q, c, learn.search(q, c), prefs.articlesRead, learn.articles().size)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), LearnUiState(articles = learn.articles(), totalArticles = learn.articles().size))

    fun onQueryChange(value: String) {
        query.value = value.take(80)
    }

    fun onCategory(value: ArticleCategory?) {
        category.value = if (category.value == value) null else value
    }

    fun article(id: String): Article? = learn.article(id)
    fun related(article: Article): List<Article> =
        learn.articles().filter { it.category == article.category && it.id != article.id }.take(3)

    fun tips() = learn.tips()

    fun markRead(id: String) {
        viewModelScope.launch { preferences.markArticleRead(id) }
    }
}
