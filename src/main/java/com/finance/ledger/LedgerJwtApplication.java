package com.finance.ledger;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class LedgerJwtApplication {

    public static void main(String[] args) {
        SpringApplication.run(LedgerJwtApplication.class, args);
    }
}
