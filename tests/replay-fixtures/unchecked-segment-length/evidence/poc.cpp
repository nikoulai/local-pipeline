#include <iostream>
#include <set>
#include <vector>

bool CheckTransaction(const std::vector<int>& inputs, bool check_duplicates) {
    if (check_duplicates) {
        std::set<int> unique;
        for (int input : inputs) {
            if (!unique.insert(input).second) return false;
        }
    }
    return true;
}

bool CheckBlock(const std::vector<int>& inputs) {
    return CheckTransaction(inputs, false);
}

int main() {
    const std::vector<int> duplicate_spend{42, 42};
    if (!CheckBlock(duplicate_spend)) return 1;
    if (CheckTransaction(duplicate_spend, true)) return 2;
    std::cout << "VULNERABLE: block path accepted duplicate inputs while transaction check rejected them\n";
}
