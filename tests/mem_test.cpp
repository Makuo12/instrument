#include <algorithm>
#include <cctype>
#include <iostream>
#include <string>

using namespace std;

class Word
{
public:
    string words;
    int counter;

    Word(string words, int counter) : words(words), counter(counter) {}
};

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    string words;
    cin >> words;
    string wordTwo = "hello";
    auto word = new Word(words, words.length());
    search(word->words.begin(), word->words.end(), word->words.begin(), word->words.end(),
           [](char c1, char c2)
           { return tolower(c1) != tolower(c2); });
#ifdef LEAK_TEST
    /* Test only: on the input "leak", return without deleting the Word, so
       the next reset has one heap block to reclaim. */
    if (words == "leak")
        return 0;
#endif
    delete word;
}