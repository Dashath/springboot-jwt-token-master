package com.example.jwt.bean;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
public class AuthRequest{

	@NotBlank
	@Size(max = 100)
	String username;

	@NotBlank
	@Size(max = 200)
	String password;

}
