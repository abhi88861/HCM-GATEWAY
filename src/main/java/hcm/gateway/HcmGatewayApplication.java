package hcm.gateway;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.cloud.client.discovery.EnableDiscoveryClient;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableDiscoveryClient
@EnableScheduling
public class HcmGatewayApplication {

	public static void main(String[] args) {
		SpringApplication.run(HcmGatewayApplication.class, args);
		System.out.println("Gateway");
	}

}
