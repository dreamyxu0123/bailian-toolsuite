function searchAndEdit(searchExpr, refineValue, newValue, type)
    gg.clearResults()
    gg.searchNumber(searchExpr, type)
    gg.refineNumber(refineValue, type)
    gg.getResults(gg.getResultsCount())
    gg.editAll(newValue, type)
end

-- 小兵
searchAndEdit("120;5632::5", "120", 0, gg.TYPE_DWORD)     
-- BOSS1
searchAndEdit("600;5632::5", "600", 0, gg.TYPE_DWORD)     
-- BOSS2
searchAndEdit("1200;5632::5", "1200", 0, gg.TYPE_DWORD)
-- 大招CD
searchAndEdit("120000;0;0;0::13", "120000", 0, gg.TYPE_DWORD)
-- 减伤
searchAndEdit("200000;0;0", "200000", 0, gg.TYPE_DWORD)

gg.toast("修改完成")