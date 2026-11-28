package uz.umd.id.exception;

public class ModuleNotActivatedException extends RuntimeException {
    private final String moduleName;

    public ModuleNotActivatedException(String moduleName) {
        super("Module '" + moduleName + "' is not activated for this project.");
        this.moduleName = moduleName;
    }

    public String getModuleName() {
        return moduleName;
    }
}
